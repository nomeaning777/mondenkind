//! HTTP(S) proxy access control: connects only to the names the policy allows an environment to
//! reach, at addresses resolved through the same safeguards as the DNS server.

use futures_util::{StreamExt, stream::FuturesUnordered};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use http::header::{HeaderName, HeaderValue};
use jiff::Timestamp;
use mondenkind_core::{
    Asked, DomainName, EgressName, EnvironmentDecision, EnvironmentDenied, EnvironmentId,
    InjectWhen, Injected, Injection, JwtAudience, JwtDenied, JwtIdentity, JwtInjected, Principal,
    SecretRef,
};
use mondenkind_dns::Resolver;
use mondenkind_http::{
    ConnectHandler, Connection, DialFuture, Inspection, Interception, OriginDialer, OriginTls,
    Rejection, RequestHandler, Route, StatusCode, Target, TargetKind, UpstreamFailure,
    UpstreamStream, upstream_stream,
};
use mondenkind_store::github::Installation;
use mondenkind_store::{SecretKind, SecretSpec};
use mondenkind_tailnet::{Node, TailnetError};
use tokio::net::TcpStream;
use tracing::{debug, info, warn};

use crate::access::{
    Access, AccessDenied, ConnectionMode, SharedPolicy, authorize_connection, authorize_request,
    authorize_tcp,
};
use crate::addresses::{self, SharedAddressBook};
use crate::egress::{Egresses, Way};
use crate::github::Minter;
use crate::google::Google;
use mondenkind_dns::ResponseCode;

use crate::env_log::{EnvLog, Event, Subject, What};
use crate::environment_names::{EnvironmentNames, Named};
use crate::gcp::{Gcp, Pinning};
use crate::inspect::BodySlots;
use crate::jwt::Jwt;
use crate::pagerduty::Pagerduty;
use crate::private_names::PrivateNames;
use crate::request_rules::{self, Applying, Tunnels};
use crate::resolve::{ResolveError, resolve_public};
use crate::secrets;
use crate::service_accounts::ServiceAccounts;
use crate::slack::Slack;
use crate::state::read;
use crate::tailnet::{self, Nodes};
use crate::upstreams::{Upstream, Upstreams};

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
    /// Makes the access tokens of Google sign-ins that are injected; none in tests that
    /// inject none.
    google: Option<Arc<Google>>,
    /// Makes the tokens of PagerDuty Apps and sign-ins that are injected; none in tests that
    /// inject none.
    pagerduty: Option<Arc<Pagerduty>>,
    /// Makes the user tokens of Slack sign-ins that are injected; none in tests that inject
    /// none.
    slack: Option<Arc<Slack>>,
    /// Makes the tokens of the cluster's service accounts that are injected; none in tests
    /// that inject none.
    service_accounts: Option<Arc<ServiceAccounts>>,
    /// The names environments have for one another: a connection to one is a connection
    /// into that environment, decided for it and led to where its definition says.
    environment_names: EnvironmentNames,
    /// The environments' own tailnet nodes, the one way an environment reaches a name that
    /// lives on the tailnet; none without a tailnet, or in tests that need none.
    nodes: Option<Arc<Nodes>>,
    /// The egresses, ways out to the internet through the tailnet's exit nodes; none without
    /// a tailnet, where an environment that is to go out through one goes nowhere.
    egresses: Option<Arc<Egresses>>,
    /// What checks the requests of connections looked into, as made with `with_tls`.
    requests: Option<Arc<PolicyRequestHandler>>,
    /// The hosts declared under names of ProxyBox's own: connections to them are looked
    /// into, and go to the addresses the configuration says, verified their own way.
    upstreams: Arc<Upstreams>,
    /// The addresses of Cloud SQL instances, learnt from the Admin API: a connection to the
    /// server side proxy's port of one is a connection to its instance.
    cloudsql: Arc<crate::cloudsql::Addresses>,
    /// The turns request bodies take in memory while request rules judge them, shared by
    /// the proxies.
    body_slots: Arc<BodySlots>,
    /// The tunnels open to hosts, cut when a request rule comes to apply to them.
    tunnels: Arc<Tunnels>,
}

/// How origins are reached by name: the safeguarded resolver and the host's network for
/// public names; for the names that live on the tailnet, ProxyBox's own node when ProxyBox
/// calls for itself (the GitHub token minter, [`dial_name`](Self::dial_name)), and never
/// when it calls for an environment ([`dial_public`](Self::dial_public)), which reaches
/// them from its own node or not at all. Shared by the connect handlers and the minter, so
/// that both take the same roads to public names.
///
/// An environment is no origin. Its name is refused here, and a connection into it goes
/// to an address the policy gave, by [`dial_environment`](Self::dial_environment).
pub struct Origins<R, D = TcpDial> {
    resolver: R,
    dial: D,
    /// Names that live on the tailnet, by ProxyBox's node, which has the tailnet's DNS
    /// settings: connected to from that node for ProxyBox's own calls, and never resolved
    /// over the host's network.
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

    /// Knows the names that live on the tailnet by `names`, and reaches them from its node
    /// for ProxyBox's own calls.
    pub fn with_private(mut self, names: Arc<PrivateNames>) -> Self {
        self.private = Some(names);
        self
    }

    /// Names environments under `names` rather than under the default domain.
    pub fn with_environment_names(mut self, names: EnvironmentNames) -> Self {
        self.environment_names = names;
        self
    }

    /// Whether `name` lives on the tailnet: under one of the suffixes its split DNS
    /// resolves with servers of its own.
    pub async fn lives_on_the_tailnet(&self, name: &DomainName) -> bool {
        match &self.private {
            Some(names) => names.covers(name).await,
            None => false,
        }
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
    /// The name lives on the tailnet, and the connection was to go a way that does not
    /// reach it: an environment reaches such a name from its own node, and from nowhere else.
    OnTheTailnet,
    /// The environment's tailnet node, which the connection was to go from, is not up.
    NodeNotUp,
    /// The egress the connection was to go out through is not up, for the reason given:
    /// its node is not on the tailnet, or its exit node is not there, offline or not
    /// approved. The connection went no other way.
    EgressNotUp { egress: EgressName, reason: String },
    /// No egress of that name is declared in ProxyBox's configuration.
    EgressNotConfigured(EgressName),
    /// The environment the connection was for did not accept it.
    Environment,
    /// The name is another environment's, which is not reached as a host.
    EnvironmentName,
}

impl DialError {
    /// What the client is told: a bad gateway, in a few words; for an environment's name
    /// asked for as a host, that it is not one; for a name on the tailnet asked for the
    /// wrong way, that it is reached only from the environment's own node.
    pub fn rejection(&self) -> Rejection {
        match self {
            DialError::Resolution(_) => bad_gateway("name resolution failed"),
            DialError::Unreachable | DialError::Tailnet => bad_gateway("could not connect"),
            DialError::OnTheTailnet => refused(
                "the name lives on the tailnet, which an environment reaches only from a node of its own",
            ),
            DialError::NodeNotUp => bad_gateway("this environment's tailnet node is not up"),
            DialError::EgressNotUp { egress, .. } => bad_gateway(format!(
                "egress {egress} is not up; the connection does not go out another way"
            )),
            DialError::EgressNotConfigured(egress) => bad_gateway(format!(
                "egress {egress} is not configured on this ProxyBox; the connection does not go out another way"
            )),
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
            DialError::OnTheTailnet => tailnet::off_the_tailnet(what, subject),
            DialError::NodeNotUp => tailnet::node_not_up(what, subject),
            // About the egress, with the host it was for as the example.
            DialError::EgressNotUp { egress, reason } => Event::failed(
                what,
                Subject::Egress(egress.clone()),
                format!("egress {egress} is not up: {reason}"),
            )
            .example(subject.to_string())
            .advice(
                "not a matter of permission: nothing goes out another way while it is down; try again later, or tell the user",
            ),
            DialError::EgressNotConfigured(egress) => Event::failed(
                what,
                Subject::Egress(egress.clone()),
                format!("egress {egress} is not configured on this ProxyBox"),
            )
            .example(subject.to_string())
            .advice("not a matter of permission: tell the user"),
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
    /// Whether request rules applied to it as it was decided on: observing ones, which let a
    /// tunnel through unseen.
    ruled: bool,
}

/// Which way an allowed connection goes on.
enum Road {
    /// To the host of the name, resolved and reached over the host's network.
    Host,
    /// To the host of the name, resolved and reached through an egress: from its node, by
    /// way of the tailnet's exit node, and in no other way.
    Egress {
        egress: EgressName,
        node: Arc<dyn Node>,
    },
    /// To a name that lives on the tailnet, from the environment's own node.
    Tailnet(Arc<dyn Node>),
    /// Into another environment, to the address its definition says for the port.
    Environment {
        other: EnvironmentId,
        to: SocketAddr,
    },
    /// To a declared upstream, at the address the configuration says, never resolved.
    Upstream(Arc<Upstream>),
    /// To a Cloud SQL instance's server side proxy, at the address the Admin API gave for
    /// it, and said is the public or the private one (`kind`), over the host's network.
    CloudSql {
        instance: mondenkind_core::CloudSqlInstance,
        to: SocketAddr,
        kind: crate::cloudsql::Kind,
    },
    /// To a Cloud SQL instance's server side proxy, at the address the Admin API gave for it
    /// and said is the public one, through an egress: from its node, by way of the tailnet's
    /// exit node, and in no other way.
    CloudSqlEgress {
        instance: mondenkind_core::CloudSqlInstance,
        to: SocketAddr,
        egress: EgressName,
        node: Arc<dyn Node>,
    },
    /// To an address a `tcp` grant names, over the host's network; never resolved.
    Address(SocketAddr),
    /// To an address a `tcp` grant names, through an egress: from its node, by way of the
    /// tailnet's exit node, and in no other way.
    AddressEgress {
        to: SocketAddr,
        egress: EgressName,
        node: Arc<dyn Node>,
    },
}

/// What a connection to a Cloud SQL instance is called where a name is wanted, in ProxyBox's
/// own log: no host has it (`.invalid`, RFC 2606), and the instance is said beside it.
fn cloudsql_name() -> DomainName {
    DomainName::parse("cloudsql.invalid").expect("a valid name")
}

/// Whether an environment can reach the tailnet now.
enum Standing {
    /// Its node is up: connections to names on the tailnet go from it.
    Node(Arc<dyn Node>),
    /// Its definition gives it a node, which is not up: joining, failed, or without a port.
    NotUp,
    /// Its definition gives it no node: nothing on the tailnet is for it.
    NoNode,
}

/// What the routes of an environment's own tailnet node are called: this, and the
/// environment's name.
const TAILNET_ROUTE: &str = "the tailnet node of ";

/// The route of the connections that go from `environment`'s own tailnet node.
fn tailnet_route(environment: &EnvironmentId) -> Route {
    Route::named(format!("{TAILNET_ROUTE}{environment}"))
}

/// The environment whose tailnet node `route` goes from; none for any other route.
fn environment_of(route: &Route) -> Option<EnvironmentId> {
    let environment = route.name()?.strip_prefix(TAILNET_ROUTE)?;
    EnvironmentId::new(environment).ok()
}

/// What the routes through an egress are called: this, and the egress's name.
const EGRESS_ROUTE: &str = "egress ";

/// The egress the client chose for the connection, if it chose one: by a name that is one.
fn chosen_egress(target: &Target) -> Result<Option<EgressName>, Rejection> {
    let Some(name) = target.egress.as_deref() else {
        return Ok(None);
    };
    EgressName::new(name).map(Some).map_err(|_| {
        info!(peer = %target.peer, host = %target.host, egress = %name, "rejected: not an egress's name");
        Rejection::new(
            StatusCode::BAD_REQUEST,
            format!("{name:?} is not the name of an egress"),
        )
    })
}

/// The route of the connections that go out through `egress`, kept apart from those that go
/// out directly and those through other egresses.
fn egress_route(egress: &EgressName) -> Route {
    Route::named(format!("{EGRESS_ROUTE}{egress}"))
}

/// The egress `route` goes out through; none for any other route.
fn egress_of(route: &Route) -> Option<EgressName> {
    let egress = route.name()?.strip_prefix(EGRESS_ROUTE)?;
    EgressName::new(egress).ok()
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
            google: None,
            pagerduty: None,
            slack: None,
            service_accounts: None,
            environment_names: EnvironmentNames::default(),
            nodes: None,
            egresses: None,
            requests: None,
            upstreams: Arc::new(Upstreams::none()),
            cloudsql: Arc::new(crate::cloudsql::Addresses::new()),
            body_slots: Arc::new(BodySlots::default()),
            tunnels: Arc::new(Tunnels::default()),
        }
    }

    /// Has request bodies that request rules judge take their turns among `slots`, shared
    /// with the other handlers. Before [`with_tls`](Self::with_tls).
    pub fn with_body_slots(mut self, slots: Arc<BodySlots>) -> Self {
        self.body_slots = slots;
        self
    }

    /// Keeps the tunnels it opens, and the connections it switches to another protocol,
    /// among `tunnels`, shared with the other handlers, for them to be cut when a request
    /// rule comes to apply to them ([`request_rules::cut_tunnels_as_rules_change`]). Before
    /// [`with_tls`](Self::with_tls).
    pub fn with_tunnels(mut self, tunnels: Arc<Tunnels>) -> Self {
        self.tunnels = tunnels;
        self
    }

    /// The tunnels it opens.
    pub fn tunnels(&self) -> &Arc<Tunnels> {
        &self.tunnels
    }

    /// Has the environments reach `upstreams` under their names, where their grants say so.
    pub fn with_upstreams(mut self, upstreams: Arc<Upstreams>) -> Self {
        self.upstreams = upstreams;
        self
    }

    /// Learns the addresses of Cloud SQL instances in `addresses`, and takes connections to
    /// them from there: shared with the other handlers, so that what one learns serves all.
    /// Before [`with_tls`](Self::with_tls), which is where the Admin API is looked into.
    pub fn with_cloudsql(mut self, addresses: Arc<crate::cloudsql::Addresses>) -> Self {
        self.cloudsql = addresses;
        self
    }

    /// Names environments under `names` rather than under the default domain; the origins
    /// are told the same ([`Origins::with_environment_names`]).
    pub fn with_environment_names(mut self, names: EnvironmentNames) -> Self {
        self.environment_names = names;
        self
    }

    /// Has the environments reach names on the tailnet from their own nodes, `nodes`. Without
    /// it, no environment reaches anything there.
    pub fn with_environment_nodes(mut self, nodes: Arc<Nodes>) -> Self {
        self.nodes = Some(nodes);
        self
    }

    /// Has the environments go out through `egresses` where their definitions or their
    /// connections say so. Without it, such an environment goes nowhere.
    pub fn with_egresses(mut self, egresses: Arc<Egresses>) -> Self {
        self.egresses = Some(egresses);
        self
    }

    /// Knows the names that live on the tailnet by `names`; for tests, where the origins
    /// are the handler's alone.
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

    /// Has `google` make the access tokens of Google sign-ins that are injected. Before
    /// [`with_tls`](Self::with_tls).
    pub fn with_google(mut self, google: Arc<Google>) -> Self {
        self.google = Some(google);
        self
    }

    /// Has `pagerduty` make the tokens of PagerDuty Apps and sign-ins that are injected.
    /// Before [`with_tls`](Self::with_tls).
    pub fn with_pagerduty(mut self, pagerduty: Arc<Pagerduty>) -> Self {
        self.pagerduty = Some(pagerduty);
        self
    }

    /// Has `slack` make the user tokens of Slack sign-ins that are injected. Before
    /// [`with_tls`](Self::with_tls).
    pub fn with_slack(mut self, slack: Arc<Slack>) -> Self {
        self.slack = Some(slack);
        self
    }

    /// Has `accounts` make the tokens of the cluster's service accounts that are injected.
    /// Before [`with_tls`](Self::with_tls).
    pub fn with_service_accounts(mut self, accounts: Arc<ServiceAccounts>) -> Self {
        self.service_accounts = Some(accounts);
        self
    }

    /// Notes `event` for the environment at `peer`, if the address is one's.
    fn note(&self, peer: IpAddr, event: Event) {
        if let Some(environment) = read(&self.policy).identify(peer) {
            self.env_log.record(&environment.id, event);
        }
    }

    /// The name `host` stands for when it is an address from the book; `host` itself when
    /// it is a name; nothing for any other address, which is no name, and which a grant for
    /// it ([`authorize_address`](Self::authorize_address)) did not let through.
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
        info!(%peer, %host, port = target.port, "rejected: address is not granted");
        // Only an IPv4 address that is public, or on a private network, can be granted, and
        // no environment's: for any other there is nothing to ask.
        let private =
            matches!(address, IpAddr::V4(v4) if mondenkind_core::on_a_private_network(v4));
        let grantable = address.is_ipv4() && (crate::is_public_address(address) || private);
        if !grantable || read(&self.policy).identify(address).is_some() {
            self.note(
                peer.ip(),
                Event::refused(What::Connect, subject, "connected by address").advice(
                    "connect by name, not by address; only an IPv4 address that is no environment's is ever granted: a public one, or one on a private network that the definitions grant",
                ),
            );
            return Err(refused("connect by name, not by address"));
        }
        // The definitions alone grant an address on a private network: whether a set that
        // may be asked for does is the log's to say, and nothing is to be asked for by
        // itself.
        if private {
            self.note(
                peer.ip(),
                Event::refused(
                    What::Connect,
                    subject,
                    "connected by address, which is not granted",
                ),
            );
            return Err(refused(format!(
                "port {} of {address} is not granted; an address on a private network is reached only where the definitions grant it, and is not asked for by itself",
                target.port
            )));
        }
        // An instance's connector connects by address, which is known once ProxyBox saw the
        // Admin API give it.
        if crate::cloudsql::is_server_port(target.port) {
            self.note(
                peer.ip(),
                Event::refused(What::Connect, subject, "connected by address")
                    .advice(format!(
                        "connect by name; or, to a Cloud SQL instance through its connector, have the connector ask {} for the instance with this environment's GCP credentials (`mondenkind gcp adc`), where {} is granted with `gcp_hosts`, then connect again; after ProxyBox restarts, the tokens the connector got before are refused too, so start it again for new ones; or, to any other server at this address, ask for it: mondenkind request --tcp {address}:{}",
                        crate::cloudsql::ADMIN_HOST,
                        crate::cloudsql::ADMIN_HOST,
                        target.port
                    )),
            );
            return Err(refused(
                "connect by name, not by address; a Cloud SQL instance's address is known once its connector has asked the Admin API for it through ProxyBox",
            ));
        }
        // What to ask for is the log's to say: the address may be granted by now, or a set
        // that grants it may be asked for.
        self.note(
            peer.ip(),
            Event::refused(
                What::Connect,
                subject,
                "connected by address, which is not granted",
            ),
        );
        Err(refused(format!(
            "port {} of {address} is not granted; connect by name, or, where there is no name, raw TCP takes a tcp grant for the address and port",
            target.port
        )))
    }

    /// Intercepts connections to hosts with limited access, presenting certificates from `tls`
    /// and checking each request against the policy; `github` mints the tokens of GitHub
    /// Apps that are injected.
    pub fn with_tls(mut self, tls: Arc<rustls::ServerConfig>, github: Arc<Minter>) -> Self {
        let requests = Arc::new(PolicyRequestHandler {
            policy: self.policy.clone(),
            connection_of: None,
            github,
            env_log: self.env_log.clone(),
            pinning: self.pinning.clone(),
            jwt: self.jwt.clone(),
            google: self.google.clone(),
            pagerduty: self.pagerduty.clone(),
            slack: self.slack.clone(),
            service_accounts: self.service_accounts.clone(),
            cloudsql: self.cloudsql.clone(),
            body_slots: self.body_slots.clone(),
            tunnels: self.tunnels.clone(),
        });
        self.requests = Some(requests.clone());
        self.interception = Some(Interception {
            tls,
            requests,
            // The host's network; a connection to a name on the tailnet gets its
            // environment's node's route when it is allowed.
            route: Route::default(),
            // Only an upstream that says so has upgrades relayed.
            upgrade: false,
        });
        self
    }

    fn authorize(&self, target: &Target) -> Result<Authorized, Rejection> {
        if let Some(allowed) = self.authorize_address(target) {
            return Ok(allowed);
        }
        if let Some(decided) = self.authorize_cloudsql(target) {
            return decided;
        }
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
            // A declared upstream is decided as a host, and reached its own way alone.
            if let Some(upstream) = self.upstreams.get(&name) {
                return self.authorize_upstream(target, by_address, upstream.clone());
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
            Ok(ConnectionMode::Tunnel(access))
                if !self.rules_for(&access.environment, &access.name).is_empty() =>
            {
                let rules = self.rules_for(&access.environment, &access.name);
                self.authorize_ruled(target, by_address, access, &rules)
            }
            Ok(ConnectionMode::Tunnel(access)) => {
                debug!(
                    environment = %access.environment,
                    %peer,
                    name = %access.name,
                    provenance = ?access.grant.provenance,
                    "allowed"
                );
                Ok(Authorized {
                    ruled: false,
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
                        ruled: false,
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

    /// The request rules that apply to `environment`'s connections to `name`.
    fn rules_for(&self, environment: &EnvironmentId, name: &DomainName) -> Applying {
        Applying::of(&read(&self.policy), environment, name)
    }

    /// A tunnel decided on under request rules that changed before it was open: refused, for
    /// the client to connect again, and have it decided under those that apply now.
    fn rules_changed(&self, access: &Access, port: u16) -> Rejection {
        self.env_log.record(
            &access.environment,
            Event::failed(
                What::Connect,
                Subject::host(access.name.clone(), Some(port)),
                "the request rules changed while the connection was made",
            )
            .advice("not a matter of permission: connect again"),
        );
        Rejection::new(
            StatusCode::SERVICE_UNAVAILABLE,
            format!(
                "the request rules for {} changed while the connection was made; connect again (ProxyBox)",
                access.name
            ),
        )
    }

    /// A connection a grant lets through as a tunnel, to a host `rules` apply to: looked
    /// into, by name, whatever the grant. Where it cannot be (it came by address, or
    /// interception is not configured), refused when a rule enforces, and let through
    /// unseen, noted, when the rules observe.
    fn authorize_ruled(
        &self,
        target: &Target,
        by_address: bool,
        access: Access,
        rules: &Applying,
    ) -> Result<Authorized, Rejection> {
        let peer = target.peer;
        let (reason, advice) = match &self.interception {
            Some(interception) if !by_address => {
                debug!(environment = %access.environment, %peer, name = %access.name, rules = rules.names(), "allowed; intercepting for request rules");
                return Ok(Authorized {
                    ruled: false,
                    access,
                    interception: Some(interception.clone()),
                    road: Road::Host,
                });
            }
            Some(_) => (
                "not inspected: connected by address, and looking into the requests takes the name",
                format!("connect to {} by name, not by address", access.name),
            ),
            None => (
                "not inspected: interception is not configured",
                "ProxyBox is not set up to look into this host's requests; tell the user"
                    .to_owned(),
            ),
        };
        self.uninspected(&access, target.port, "a tunnel", rules, reason, &advice)?;
        debug!(environment = %access.environment, %peer, name = %access.name, rules = rules.names(), "allowed: a tunnel, unseen by the observing request rules");
        Ok(Authorized {
            ruled: !rules.is_empty(),
            access,
            interception: None,
            road: Road::Host,
        })
    }

    /// A connection to a host `rules` apply to that goes on unseen, `what` it is: refused
    /// when one of them enforces, with `advice`; noted for each, as observing rules note
    /// what they would refuse, otherwise.
    fn uninspected(
        &self,
        access: &Access,
        port: u16,
        what: &str,
        rules: &Applying,
        reason: &str,
        advice: &str,
    ) -> Result<(), Rejection> {
        if rules.enforced() {
            info!(environment = %access.environment, name = %access.name, port, rules = rules.names(), "rejected: {reason}");
            self.env_log.record(
                &access.environment,
                Event::refused(
                    What::Connect,
                    Subject::host(access.name.clone(), Some(port)),
                    format!("request rule {}: {reason}", rules.names()),
                )
                .advice(advice.to_owned()),
            );
            return Err(refused(format!(
                "{what} to {} is not looked into, and request rule {} looks into what goes to it: {advice}",
                access.name,
                rules.names()
            )));
        }
        for rule in rules.iter() {
            request_rules::observed(
                &self.policy,
                &access.environment,
                rule,
                &access.name,
                &format!("{what} on port {port}"),
                reason,
                None,
                None,
            );
        }
        Ok(())
    }

    /// A connection to a declared upstream: over HTTPS on port 443 alone, allowed as a
    /// connection to any host is, and always looked into, whatever the grant, so that the
    /// environment sees ProxyBox's certificates and never the host's. No `tcp` grant reaches
    /// it, and nothing goes to it as a tunnel.
    fn authorize_upstream(
        &self,
        target: &Target,
        by_address: bool,
        upstream: Arc<Upstream>,
    ) -> Result<Authorized, Rejection> {
        let peer = target.peer;
        let name = &upstream.name;
        if target.kind != TargetKind::Tunnel || target.port != HTTPS_PORT {
            let what = match target.kind {
                TargetKind::Http => What::Http,
                TargetKind::Tunnel => What::Connect,
            };
            info!(%peer, %name, port = target.port, "rejected: an upstream is reached over HTTPS on port {HTTPS_PORT} alone");
            self.note(
                peer.ip(),
                Event::refused(
                    what,
                    Subject::host(name.clone(), Some(target.port)),
                    "reached over HTTPS on port 443 alone",
                )
                .advice(format!("use https://{name}/")),
            );
            return Err(refused(format!(
                "{name} is reached over HTTPS on port {HTTPS_PORT} alone"
            )));
        }
        let access = match authorize_connection(&self.policy, peer.ip(), name.as_str()) {
            Ok(ConnectionMode::Tunnel(access) | ConnectionMode::Intercept(access)) => access,
            Err(denied @ AccessDenied::UnknownEnvironment) => {
                warn!(%peer, %name, "rejected: {denied}");
                return Err(forbidden(denied.to_string()));
            }
            Err(denied) => {
                info!(%peer, %name, "rejected: {denied}");
                self.note(
                    peer.ip(),
                    Event::refused(What::Http, Subject::host(name.clone(), None), "not granted"),
                );
                return Err(refused(denied));
            }
        };
        let subject = Subject::host(name.clone(), Some(target.port));
        if by_address {
            info!(environment = %access.environment, %peer, %name, address = %target.host, "rejected: an upstream is looked into, which takes the name");
            self.env_log.record(
                &access.environment,
                Event::refused(
                    What::Connect,
                    subject,
                    "limited access is looked into, which takes the name",
                )
                .advice(format!("connect to {name} by name, not by address")),
            );
            return Err(refused(format!(
                "access to {name} is looked into; connect to it by name"
            )));
        }
        let Some(interception) = &self.interception else {
            info!(environment = %access.environment, %peer, %name, "rejected: an upstream is looked into, and interception is not configured");
            self.env_log.record(
                &access.environment,
                Event::refused(
                    What::Connect,
                    subject,
                    "an upstream is looked into, and interception is not configured",
                )
                .advice("ProxyBox is not set up to look into this host's requests; tell the user"),
            );
            return Err(refused(
                "this host is looked into and interception is not configured",
            ));
        };
        debug!(environment = %access.environment, %peer, %name, upstream = %upstream.key, address = %upstream.address, "allowed: an upstream; intercepting");
        Ok(Authorized {
            ruled: false,
            access,
            interception: Some(interception.clone()),
            road: Road::Upstream(upstream),
        })
    }

    /// A connection to an address, on a port, that a `tcp` grant of the environment's names:
    /// allowed as raw TCP is; `None` when no such grant covers it, for the other rules to
    /// decide. A plain HTTP request that the proxy forwards goes too: it is some of what the
    /// grant lets through, and no grant for HTTP(S) can name an address.
    ///
    /// What is on the internet is reached, as for the addresses names resolve to, and what is
    /// on a private network where the definitions grant it, which the policy sees to. The
    /// other rules decide, whatever the grant names, on any other address that is not
    /// public (this host's, a link-local one), and on one that is known to be another
    /// thing's: an address that stands for a name, an environment's, and a Cloud SQL
    /// instance's in its VPC (`PRIVATE`).
    fn authorize_address(&self, target: &Target) -> Option<Authorized> {
        let address: Ipv4Addr = target.host.parse().ok()?;
        if !crate::is_public_address(address.into())
            && !mondenkind_core::on_a_private_network(address)
        {
            return None;
        }
        // ProxyBox's own addresses stand for names, whichever range they are from: the one
        // configured, or an earlier one whose addresses are still answered for.
        if let Some(book) = &self.tcp_addresses {
            let book = addresses::lock(book);
            if book.is_in_range(address) || book.name_of(address).is_some() {
                return None;
            }
        }
        let now = Timestamp::now();
        let in_a_vpc = self
            .cloudsql
            .instances_at(address.into(), now)
            .iter()
            .any(|(_, kind)| *kind == crate::cloudsql::Kind::Private);
        if in_a_vpc {
            return None;
        }
        let (peer, port) = (target.peer, target.port);
        let policy = read(&self.policy);
        // Another environment is reached by its name, where both sides say so.
        if policy.identify(address.into()).is_some() {
            return None;
        }
        let environment = policy.identify(peer.ip())?.id.clone();
        let mondenkind_core::Decision::Allow(grant) =
            policy.tcp_address_decision(&environment, address, port, now)
        else {
            return None;
        };
        debug!(%environment, %peer, %address, port, provenance = ?grant.provenance, "allowed: raw tcp to an address");
        Some(Authorized {
            ruled: false,
            access: Access {
                environment,
                // For ProxyBox's own log; the road has the address, and nothing is resolved.
                name: DomainName::parse(&address.to_string()).expect("digits and dots"),
                grant,
            },
            interception: None,
            road: Road::Address(SocketAddr::from((address, port))),
        })
    }

    /// A connection to an address the Admin API gave for a Cloud SQL instance: allowed to
    /// the server side proxy's port when the environment is granted the instance, refused
    /// otherwise; `None` when the address stands for no instance, for the other rules to
    /// decide. Nothing inside is looked at: it is TLS between the connector and the
    /// instance.
    fn authorize_cloudsql(&self, target: &Target) -> Option<Result<Authorized, Rejection>> {
        if target.kind != TargetKind::Tunnel {
            return None;
        }
        let address = target
            .host
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .ok()?;
        // ProxyBox's own addresses stand for names, whatever an instance's network uses.
        if let (IpAddr::V4(v4), Some(book)) = (address, &self.tcp_addresses)
            && addresses::lock(book).is_in_range(v4)
        {
            return None;
        }
        let now = Timestamp::now();
        let instances = self.cloudsql.instances_at(address, now);
        let (first, _) = instances.first()?.clone();
        let (peer, port) = (target.peer, target.port);
        let (environment, granted) = {
            let policy = read(&self.policy);
            let Some(environment) = policy.identify(peer.ip()).map(|e| e.id.clone()) else {
                warn!(%peer, %address, port, "rejected: {}", AccessDenied::UnknownEnvironment);
                return Some(Err(forbidden(AccessDenied::UnknownEnvironment.to_string())));
            };
            let granted = instances.iter().find_map(|(instance, kind)| {
                match policy.cloudsql_decision(&environment, instance, now) {
                    mondenkind_core::Decision::Allow(grant) => {
                        Some((instance.clone(), *kind, grant))
                    }
                    mondenkind_core::Decision::Deny(_) => None,
                }
            });
            (environment, granted)
        };
        Some(match granted {
            Some((instance, kind, grant)) if crate::cloudsql::is_server_port(port) => {
                info!(
                    %environment,
                    %peer,
                    %instance,
                    %address,
                    port,
                    provenance = ?grant.provenance,
                    "allowed: cloud sql"
                );
                Ok(Authorized {
                    ruled: false,
                    access: Access {
                        environment,
                        name: cloudsql_name(),
                        grant,
                    },
                    interception: None,
                    road: Road::CloudSql {
                        instance,
                        to: SocketAddr::new(address, port),
                        kind,
                    },
                })
            }
            Some((instance, _, _)) => {
                info!(%environment, %peer, %instance, %address, port, "rejected: a Cloud SQL instance is reached on its server side proxy's port alone");
                self.env_log.record(
                    &environment,
                    Event::refused(
                        What::Connect,
                        Subject::CloudSql(instance.clone()),
                        "port is not the server side proxy's",
                    )
                    .example(format!("port {port}"))
                    .advice(format!(
                        "a Cloud SQL instance is reached through its connectors, on port {}; use the Cloud SQL Auth Proxy or a connector",
                        mondenkind_core::CLOUDSQL_SERVER_PORT
                    )),
                );
                Err(refused(format!(
                    "port {port} of Cloud SQL instance {instance} is not reached; its connectors connect to port {}",
                    mondenkind_core::CLOUDSQL_SERVER_PORT
                )))
            }
            None => {
                info!(%environment, %peer, instance = %first, %address, port, "rejected: cloud sql instance not granted");
                self.env_log.record(
                    &environment,
                    Event::refused(
                        What::Connect,
                        Subject::CloudSql(first.clone()),
                        "not granted",
                    ),
                );
                Err(refused(format!(
                    "Cloud SQL instance {first} is not granted; it takes a cloudsql grant for the instance"
                )))
            }
        })
    }

    /// A raw TCP tunnel: allowed when a `tcp` grant covers the host and the port, and never
    /// intercepted, since there is nothing inside to look at.
    fn authorize_tcp(&self, target: &Target, host: &str) -> Result<Authorized, Rejection> {
        let peer = target.peer;
        match authorize_tcp(&self.policy, peer.ip(), host, target.port) {
            Ok(access) if !self.rules_for(&access.environment, &access.name).is_empty() => {
                let rules = self.rules_for(&access.environment, &access.name);
                let what = format!("raw TCP to port {}", target.port);
                self.uninspected(&access, target.port, &what, &rules, "not inspected: raw TCP, which a tcp grant lets through unseen", "reach the host over HTTPS on port 443, by name, where the rule looks into the requests; a tcp grant does not get past a request rule")?;
                debug!(environment = %access.environment, %peer, name = %access.name, port = target.port, rules = rules.names(), "allowed: raw tcp, unseen by the observing request rules");
                Ok(Authorized {
                    ruled: !rules.is_empty(),
                    access,
                    interception: None,
                    road: Road::Host,
                })
            }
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
                    ruled: false,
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
            Road::Host => self.origins.dial_public(name, port).await,
            Road::Egress { egress, node } => self.origins.dial_out(egress, node, name, port).await,
            Road::Tailnet(node) => dial_from_node(node, name, port).await,
            Road::Environment { to, .. } => self.origins.dial_environment(name, *to).await,
            Road::Upstream(upstream) => self.origins.dial_upstream(upstream).await,
            Road::CloudSql { instance, to, .. } => {
                let subject = Subject::CloudSql(instance.clone());
                self.origins.dial_address(&subject, *to).await
            }
            Road::CloudSqlEgress {
                instance,
                to,
                egress,
                node,
            } => {
                let subject = Subject::CloudSql(instance.clone());
                dial_address_out(&subject, *to, egress, node).await
            }
            Road::Address(to) => {
                let subject = Subject::address(to.ip(), Some(to.port()));
                self.origins.dial_address(&subject, *to).await
            }
            Road::AddressEgress { to, egress, node } => {
                let subject = Subject::address(to.ip(), Some(to.port()));
                dial_address_out(&subject, *to, egress, node).await
            }
        }
    }

    /// Where the policy sent a connection to a host. A name that lives on the tailnet goes
    /// on from the environment's own node, and in no other way: refused when the
    /// environment's definition gives it no node, failed when its node is not up. ProxyBox's
    /// own node is never the way, nor the host's network. Every other road stays as it was.
    async fn onto_the_tailnet(
        &self,
        road: Road,
        access: &Access,
        port: u16,
    ) -> Result<Road, Rejection> {
        if !matches!(road, Road::Host) || !self.origins.lives_on_the_tailnet(&access.name).await {
            return Ok(road);
        }
        let (environment, name) = (&access.environment, &access.name);
        let subject = Subject::host(name.clone(), Some(port));
        match self.standing(environment) {
            Standing::Node(node) => {
                debug!(%environment, %name, port, node = node.hostname(), "on the tailnet: from the environment's node");
                Ok(Road::Tailnet(node))
            }
            Standing::NoNode => {
                info!(%environment, %name, port, "rejected: the name lives on the tailnet, and the environment has no node there");
                self.env_log.record(
                    environment,
                    tailnet::off_the_tailnet(What::Connect, subject),
                );
                Err(refused(format!(
                    "{name} lives on the tailnet, and this environment has no node there"
                )))
            }
            Standing::NotUp => {
                warn!(%environment, %name, port, "rejected: the name lives on the tailnet, and the environment's node is not up");
                self.env_log
                    .record(environment, tailnet::node_not_up(What::Connect, subject));
                Err(DialError::NodeNotUp.rejection())
            }
        }
    }

    /// Where the policy sent a connection to a host off the tailnet, to a public address a
    /// `tcp` grant names, or to a Cloud SQL instance's public address (one the Admin API said
    /// is `PRIMARY`, in a public range), when it is to go out through an egress: the one the
    /// connection chose (`chosen`), or else the one the environment's definition names.
    /// Through it, while a set of the environment's gives it and its node is on the tailnet;
    /// refused when no set gives it, failed when it is not there. Never directly instead. A
    /// name on the tailnet, another environment, a declared upstream, an address on a private
    /// network that a `tcp` grant names (ProxyBox's network's, not the internet), an
    /// instance's private address (`PRIVATE`, whatever its range: the instance's VPC, not the
    /// internet), and a connection for which no egress is named stay as they were.
    fn out_through_egress(
        &self,
        road: Road,
        access: &Access,
        port: u16,
        chosen: Option<EgressName>,
    ) -> Result<Road, Rejection> {
        let subject = match &road {
            Road::Host => Subject::host(access.name.clone(), Some(port)),
            Road::CloudSql {
                instance,
                to,
                kind: crate::cloudsql::Kind::Primary,
            } if crate::is_public_address(to.ip()) => Subject::CloudSql(instance.clone()),
            Road::Address(to) if crate::is_public_address(to.ip()) => {
                Subject::address(to.ip(), Some(to.port()))
            }
            _ => return Ok(road),
        };
        let environment = &access.environment;
        let (egress, allowed) = {
            let policy = read(&self.policy);
            let Some(egress) =
                chosen.or_else(|| policy.definitions().egress.get(environment).cloned())
            else {
                return Ok(road);
            };
            let allowed = policy
                .check_egress(environment, &egress, Timestamp::now())
                .is_allowed();
            (egress, allowed)
        };
        let name = &access.name;
        if !allowed {
            info!(%environment, %name, port, %egress, "rejected: the egress is not given to the environment");
            self.env_log.record(
                environment,
                Event::refused(
                    What::Connect,
                    Subject::Egress(egress.clone()),
                    "not granted",
                )
                .example(subject.to_string()),
            );
            return Err(refused(format!(
                "egress {egress} is not granted to this environment, and the connection does not go out another way"
            )));
        }
        let error = match self.egresses.as_ref().map(|egresses| egresses.way(&egress)) {
            Some(Way::Node(node)) => {
                debug!(%environment, %name, port, %egress, "out through the egress");
                return Ok(match road {
                    Road::CloudSql { instance, to, .. } => Road::CloudSqlEgress {
                        instance,
                        to,
                        egress,
                        node,
                    },
                    Road::Address(to) => Road::AddressEgress { to, egress, node },
                    _ => Road::Egress { egress, node },
                });
            }
            Some(Way::NotJoined) => DialError::EgressNotUp {
                egress,
                reason: "its node is not on the tailnet".to_owned(),
            },
            Some(Way::NotConfigured) | None => DialError::EgressNotConfigured(egress),
        };
        warn!(%environment, %name, port, "rejected: {}", error.rejection().reason);
        self.env_log
            .record(environment, error.event(What::Connect, subject));
        Err(error.rejection())
    }

    /// Notes a connection that went out through an egress, in ProxyBox's log and in the
    /// environment's, which counts it on the audit trail too (`egress:<name>`): the exit
    /// node sees the egress node alone, and this is where it says which environment it was.
    fn note_egress(&self, road: &Road, access: &Access, port: u16) {
        let (Road::Egress { egress, .. }
        | Road::CloudSqlEgress { egress, .. }
        | Road::AddressEgress { egress, .. }) = road
        else {
            return;
        };
        info!(environment = %access.environment, name = %access.name, port, %egress, "out through the egress");
        self.env_log.record(
            &access.environment,
            Event::allowed(What::Connect, Subject::Egress(egress.clone())),
        );
    }

    /// Whether `environment` can reach the tailnet now: by its definition, and by its node.
    fn standing(&self, environment: &EnvironmentId) -> Standing {
        if !read(&self.policy)
            .definitions()
            .nodes
            .contains_key(environment)
        {
            return Standing::NoNode;
        }
        match self
            .nodes
            .as_ref()
            .and_then(|nodes| nodes.node(environment))
        {
            Some(node) => Standing::Node(node),
            None => Standing::NotUp,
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
                    ruled: false,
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

    /// A connection on an environment's behalf to `name`, a host off the tailnet, through
    /// `egress`, whose node is `node`: the name resolved by the node, which asks the exit
    /// node's resolver, every address public or none dialed, and the first that answers
    /// reached from the node, through the exit node. Nothing is resolved or dialed over the
    /// host's network; while the exit node is not up, it fails.
    pub async fn dial_out(
        &self,
        egress: &EgressName,
        node: &Arc<dyn Node>,
        name: &DomainName,
        port: u16,
    ) -> Result<UpstreamStream, DialError> {
        self.refuse_environment_names(name, port)?;
        if self.lives_on_the_tailnet(name).await {
            warn!(%name, port, %egress, "rejected: the name lives on the tailnet, which is not reached through an egress");
            return Err(DialError::OnTheTailnet);
        }
        let not_up = |reason: String| DialError::EgressNotUp {
            egress: egress.clone(),
            reason,
        };
        let addresses = match tokio::time::timeout(
            DEFAULT_DIAL_TIMEOUT,
            node.resolve(name.as_str()),
        )
        .await
        {
            Ok(Ok(addresses)) => addresses,
            Ok(Err(TailnetError::ExitNodeNotUp(reason))) => {
                warn!(%name, %egress, %reason, "rejected: the egress is not up");
                return Err(not_up(reason));
            }
            Ok(Err(error)) => {
                warn!(%name, %egress, %error, "rejected: name resolution through the egress failed");
                return Err(DialError::Resolution(ResolveError::Upstream(Box::new(
                    error,
                ))));
            }
            Err(_elapsed) => {
                warn!(%name, %egress, "rejected: name resolution through the egress timed out");
                return Err(DialError::Resolution(ResolveError::Upstream(
                    "no answer in time".into(),
                )));
            }
        };
        if addresses.is_empty() {
            warn!(%name, %egress, "rejected: the name has no address through the egress");
            return Err(DialError::Resolution(ResolveError::NoAddress {
                name: name.clone(),
            }));
        }
        // An address on a private network, however it came, is not the internet: through the
        // exit node it would be the exit node's own network.
        if let Some(address) = addresses.iter().find(|a| !crate::is_public_address(**a)) {
            warn!(%name, %egress, %address, "rejected: the name resolves to a non-public address through the egress");
            return Err(DialError::Resolution(ResolveError::NonPublic {
                name: hickory_proto::rr::Name::from_ascii(name.as_str())
                    .unwrap_or_else(|_| hickory_proto::rr::Name::root()),
                address: *address,
            }));
        }
        let attempt = |target: SocketAddr| async move {
            let address = mondenkind_tailnet::Target::Address(target.ip());
            let connecting = node.connect(&address, port);
            match tokio::time::timeout(DEFAULT_DIAL_TIMEOUT, connecting).await {
                Ok(result) => result,
                Err(_elapsed) => Err(TailnetError::Backend(format!(
                    "no answer from {target} within {DEFAULT_DIAL_TIMEOUT:?}"
                ))),
            }
        };
        match first_to_answer(addresses, port, attempt).await {
            Ok((target, stream)) => {
                debug!(%name, address = %target.ip(), port, %egress, node = node.hostname(), "connected through the egress");
                Ok(upstream_stream(stream))
            }
            Err(errors) => {
                if let Some(reason) = errors.iter().find_map(|(_, error)| match error {
                    TailnetError::ExitNodeNotUp(reason) => Some(reason.clone()),
                    _ => None,
                }) {
                    warn!(%name, port, %egress, %reason, "rejected: the egress is not up");
                    return Err(not_up(reason));
                }
                let errors: Vec<String> = errors
                    .iter()
                    .map(|(target, error)| format!("{}: {error}", target.ip()))
                    .collect();
                warn!(%name, port, %egress, errors = errors.join("; "), "rejected: could not connect through the egress");
                Err(DialError::Unreachable)
            }
        }
    }

    /// A connection on an environment's behalf to a declared upstream: to the address the
    /// configuration says, over the host's network. Nothing is resolved.
    pub async fn dial_upstream(&self, upstream: &Upstream) -> Result<UpstreamStream, DialError> {
        let (name, address) = (&upstream.name, upstream.address);
        match self.dial.dial(address).await {
            Ok(stream) => {
                debug!(%name, %address, upstream = %upstream.key, "connected to the upstream");
                Ok(upstream_stream(stream))
            }
            Err(error) => {
                warn!(%name, %address, upstream = %upstream.key, %error, "rejected: could not connect to the upstream");
                Err(DialError::Unreachable)
            }
        }
    }

    /// Connects to `to`, the address `subject` is at, which the policy let the environment
    /// reach: the one the Admin API gave for a Cloud SQL instance, or the one a `tcp` grant
    /// names. Over the host's network, which must reach an instance's private address when
    /// that is the one used. Nothing is resolved.
    async fn dial_address(
        &self,
        subject: &Subject,
        to: SocketAddr,
    ) -> Result<UpstreamStream, DialError> {
        match self.dial.dial(to).await {
            Ok(stream) => {
                debug!(%subject, %to, "connected to the address");
                Ok(upstream_stream(stream))
            }
            Err(error) => {
                warn!(%subject, %to, %error, "rejected: could not connect to the address");
                Err(DialError::Unreachable)
            }
        }
    }

    /// ProxyBox's own connection to `name` (the GitHub token minter's): a name that lives on
    /// the tailnet from ProxyBox's node, which resolves it there; any other through the
    /// safeguarded resolver, to the first address that answers. Never for an environment,
    /// which goes by [`dial_public`](Self::dial_public).
    pub async fn dial_name(
        &self,
        name: &DomainName,
        port: u16,
    ) -> Result<UpstreamStream, DialError> {
        self.refuse_environment_names(name, port)?;
        if let Some(names) = &self.private
            && names.covers(name).await
        {
            return dial_from_node(names.node(), name, port).await;
        }
        self.dial_resolved(name, port).await
    }

    /// A connection on an environment's behalf to `name`, a host off the tailnet: through
    /// the safeguarded resolver, to the first address that answers. A name that lives on the
    /// tailnet is refused here, resolved nowhere and reached from no node: an environment
    /// reaches it from its own node ([`dial_from_node`]), or not at all.
    pub async fn dial_public(
        &self,
        name: &DomainName,
        port: u16,
    ) -> Result<UpstreamStream, DialError> {
        self.refuse_environment_names(name, port)?;
        if self.lives_on_the_tailnet(name).await {
            warn!(%name, port, "rejected: the name lives on the tailnet, which is not reached this way");
            return Err(DialError::OnTheTailnet);
        }
        self.dial_resolved(name, port).await
    }

    /// An environment is no host: whoever gets here with one's name got past the policy by
    /// a grant for hosts, and no such grant reaches an environment.
    fn refuse_environment_names(&self, name: &DomainName, port: u16) -> Result<(), DialError> {
        if self.environment_names.classify(name) != Named::Host {
            warn!(%name, port, "rejected: an environment's name asked for as a host");
            return Err(DialError::EnvironmentName);
        }
        Ok(())
    }

    /// Resolves `name` through the safeguarded resolver and connects to the first address
    /// that answers, over the host's network.
    async fn dial_resolved(
        &self,
        name: &DomainName,
        port: u16,
    ) -> Result<UpstreamStream, DialError> {
        let addresses = resolve_public(&self.resolver, name)
            .await
            .map_err(|error| {
                warn!(%name, %error, "rejected: name resolution failed");
                DialError::Resolution(error)
            })?;
        match first_to_answer(addresses, port, |target| self.dial.dial(target)).await {
            Ok((target, stream)) => {
                debug!(%name, address = %target.ip(), port, "connected");
                Ok(upstream_stream(stream))
            }
            Err(errors) => {
                let errors: Vec<String> = errors
                    .iter()
                    .map(|(target, error)| format!("{}: {error}", target.ip()))
                    .collect();
                warn!(%name, port, errors = errors.join("; "), "rejected: could not connect");
                Err(DialError::Unreachable)
            }
        }
    }
}

/// Connects to the first of `addresses` that answers on `port`, with `connect`; every
/// attempt's error when none does.
///
/// Attempts overlap (RFC 8305's idea): the next address is tried when the previous attempt
/// fails, or after a short wait while it is still pending, so that an address that does not
/// answer costs a moment, not its whole timeout. The first connection wins; the others are
/// dropped.
async fn first_to_answer<S, E, F>(
    addresses: Vec<IpAddr>,
    port: u16,
    connect: impl Fn(SocketAddr) -> F,
) -> Result<(SocketAddr, S), Vec<(SocketAddr, E)>>
where
    E: std::fmt::Display,
    F: Future<Output = Result<S, E>>,
{
    let mut pending: FuturesUnordered<_> = FuturesUnordered::new();
    let mut remaining = addresses.into_iter();
    let mut errors = Vec::new();
    let mut start_next = |pending: &mut FuturesUnordered<_>| match remaining.next() {
        Some(address) => {
            let target = SocketAddr::new(address, port);
            let attempt = connect(target);
            pending.push(async move { (target, attempt.await) });
            true
        }
        None => false,
    };
    start_next(&mut pending);
    while !pending.is_empty() {
        let stagger = tokio::time::sleep(ATTEMPT_STAGGER);
        tokio::select! {
            finished = pending.next() => match finished {
                Some((target, Ok(stream))) => return Ok((target, stream)),
                Some((target, Err(error))) => {
                    debug!(address = %target.ip(), port, %error, "connection attempt failed");
                    errors.push((target, error));
                    start_next(&mut pending);
                }
                None => break,
            },
            _ = stagger => {
                start_next(&mut pending);
            }
        }
    }
    Err(errors)
}

/// A name that lives on the tailnet, connected to from `node`, which resolves it there; the
/// addresses are private and stay with the node.
pub async fn dial_from_node(
    node: &Arc<dyn Node>,
    name: &DomainName,
    port: u16,
) -> Result<UpstreamStream, DialError> {
    let target = mondenkind_tailnet::Target::Name(name.to_string());
    let attempt = node.connect(&target, port);
    let node = node.hostname();
    match tokio::time::timeout(DEFAULT_DIAL_TIMEOUT, attempt).await {
        Ok(Ok(stream)) => {
            debug!(%name, port, node, "connected over the tailnet");
            Ok(upstream_stream(stream))
        }
        Ok(Err(error)) => {
            warn!(%name, port, node, %error, "rejected: could not connect over the tailnet");
            Err(DialError::Tailnet)
        }
        Err(_elapsed) => {
            warn!(%name, port, node, "rejected: connection over the tailnet timed out");
            Err(DialError::Tailnet)
        }
    }
}

/// Connects to `to`, the public address `subject` is at (a Cloud SQL instance's, or the one a
/// `tcp` grant names), through `egress`, whose node is `node`: reached from the node, through
/// the exit node. There is no name to resolve, and nothing is dialed over the host's network;
/// while the exit node is not up, it fails.
async fn dial_address_out(
    subject: &Subject,
    to: SocketAddr,
    egress: &EgressName,
    node: &Arc<dyn Node>,
) -> Result<UpstreamStream, DialError> {
    let address = mondenkind_tailnet::Target::Address(to.ip());
    let attempt = node.connect(&address, to.port());
    let node = node.hostname();
    match tokio::time::timeout(DEFAULT_DIAL_TIMEOUT, attempt).await {
        Ok(Ok(stream)) => {
            debug!(%subject, %to, %egress, node, "connected to the address through the egress");
            Ok(upstream_stream(stream))
        }
        Ok(Err(TailnetError::ExitNodeNotUp(reason))) => {
            warn!(%subject, %to, %egress, %reason, "rejected: the egress is not up");
            Err(DialError::EgressNotUp {
                egress: egress.clone(),
                reason,
            })
        }
        Ok(Err(error)) => {
            warn!(%subject, %to, %egress, %error, "rejected: could not connect to the address through the egress");
            Err(DialError::Unreachable)
        }
        Err(_elapsed) => {
            warn!(%subject, %to, %egress, "rejected: connection to the address through the egress timed out");
            Err(DialError::Unreachable)
        }
    }
}

impl<R: Resolver, D: Dial> ConnectHandler for PolicyConnectHandler<R, D> {
    async fn connect(&self, target: Target) -> Result<Connection, Rejection> {
        let Authorized {
            access,
            interception,
            road,
            ruled,
        } = self.authorize(&target)?;
        let road = self.onto_the_tailnet(road, &access, target.port).await?;
        let chosen = chosen_egress(&target)?;
        let road = self.out_through_egress(road, &access, target.port, chosen)?;
        let subject = match &road {
            Road::Host | Road::Egress { .. } | Road::Tailnet(_) | Road::Upstream(_) => {
                Subject::host(access.name.clone(), Some(target.port))
            }
            Road::Environment { other, .. } => {
                Subject::environment(other.clone(), access.name.clone(), Some(target.port))
            }
            Road::CloudSql { instance, .. } | Road::CloudSqlEgress { instance, .. } => {
                Subject::CloudSql(instance.clone())
            }
            Road::Address(to) | Road::AddressEgress { to, .. } => {
                Subject::address(to.ip(), Some(to.port()))
            }
        };
        match interception {
            // The proxy connects to intercepted hosts itself, as requests come, from its pool:
            // that of the environment's node for a name on the tailnet.
            Some(mut interception) => {
                match &road {
                    Road::Tailnet(_) => interception.route = tailnet_route(&access.environment),
                    // To the address the configuration says, verified the upstream's way.
                    Road::Upstream(upstream) => {
                        interception.route = upstream.route();
                        interception.upgrade = upstream.upgrade;
                    }
                    Road::Egress { egress, .. } => {
                        interception.route = egress_route(egress);
                        // Every request of the connection goes out through the egress, and
                        // only while the environment holds it and it is up.
                        if let Some(egresses) = &self.egresses {
                            // Its requests are decided as the environment's it was made for,
                            // whose egress it goes out through, and no other's.
                            let inner: Arc<dyn RequestHandler> = match &self.requests {
                                Some(requests) => {
                                    Arc::new(requests.for_connection_of(access.environment.clone()))
                                }
                                None => interception.requests,
                            };
                            interception.requests = Arc::new(ThroughEgress {
                                inner,
                                egress: egress.clone(),
                                environment: access.environment.clone(),
                                policy: self.policy.clone(),
                                egresses: egresses.clone(),
                                env_log: self.env_log.clone(),
                            });
                        }
                    }
                    Road::Host
                    | Road::Environment { .. }
                    | Road::CloudSql { .. }
                    | Road::CloudSqlEgress { .. }
                    | Road::Address(_)
                    | Road::AddressEgress { .. } => {}
                }
                self.env_log
                    .record(&access.environment, Event::allowed(What::Connect, subject));
                self.note_egress(&road, &access, target.port);
                Ok(Connection::Intercept { interception })
            }
            None => match self.dial_on(&road, &access.name, target.port).await {
                Ok(stream) => {
                    debug!(environment = %access.environment, name = %access.name, "tunnel connected");
                    // A tunnel to a host is cut when a request rule comes to apply to it; one
                    // whose rules changed while it was made, refused, to be decided again.
                    let stream = match &road {
                        Road::Host | Road::Egress { .. } | Road::Tailnet(_) => {
                            match self.tunnels.open(
                                &self.policy,
                                access.environment.clone(),
                                access.name.clone(),
                                ruled,
                                stream,
                            ) {
                                Some(stream) => upstream_stream(stream),
                                None => return Err(self.rules_changed(&access, target.port)),
                            }
                        }
                        _ => stream,
                    };
                    self.env_log
                        .record(&access.environment, Event::allowed(What::Connect, subject));
                    self.note_egress(&road, &access, target.port);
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

    async fn dial(
        &self,
        route: &Route,
        host: &str,
        port: u16,
    ) -> Result<UpstreamStream, Rejection> {
        let name = DomainName::parse(host).map_err(|error| {
            warn!(%host, %error, "rejected: malformed name");
            bad_gateway("malformed name")
        })?;
        // A declared upstream, looked into: to its address, whatever the name.
        if let Some(upstream) = self.upstreams.of_route(route) {
            return self
                .origins
                .dial_upstream(upstream)
                .await
                .map_err(|error| error.rejection());
        }
        let dialed = match (environment_of(route), egress_of(route)) {
            // A name on the tailnet, looked into: from the environment's node, while it is up.
            (Some(environment), _) => match self
                .nodes
                .as_ref()
                .and_then(|nodes| nodes.node(&environment))
            {
                Some(node) => dial_from_node(&node, &name, port).await,
                None => {
                    warn!(%environment, %name, port, "rejected: the environment's tailnet node is not up");
                    Err(DialError::NodeNotUp)
                }
            },
            // A host looked into whose connections go out through an egress: through it, while
            // it is there.
            (None, Some(egress)) => {
                match self.egresses.as_ref().map(|egresses| egresses.way(&egress)) {
                    Some(Way::Node(node)) => {
                        self.origins.dial_out(&egress, &node, &name, port).await
                    }
                    Some(Way::NotJoined) => {
                        warn!(%name, port, %egress, "rejected: the egress's node is not on the tailnet");
                        Err(DialError::EgressNotUp {
                            egress,
                            reason: "its node is not on the tailnet".to_owned(),
                        })
                    }
                    Some(Way::NotConfigured) | None => {
                        warn!(%name, port, %egress, "rejected: the egress is not configured");
                        Err(DialError::EgressNotConfigured(egress))
                    }
                }
            }
            (None, None) => self.origins.dial_public(&name, port).await,
        };
        dialed.map_err(|error| error.rejection())
    }

    /// A declared upstream's certificates, and the name they are for; the proxy's own way
    /// for every other route.
    fn origin_tls(&self, route: &Route) -> Option<OriginTls> {
        self.upstreams
            .of_route(route)
            .map(|upstream| upstream.tls.clone())
    }
}

/// The requests of a connection looked into that goes out through an egress. The egress
/// was chosen, and the environment held it, when the connection was made; the connection
/// may last longer than either. Each request is let through only while the environment
/// still holds the egress (an approval that gave it may have ended) and the egress is up
/// (its exit node may have gone, or no longer fit), and is then checked as any other. Both
/// are about the environment the connection was made for: a request from an address that
/// has since passed to another environment is refused, since the request would be checked
/// as that one's. Which egress is the connection's does not change: a change of the
/// environment's own egress takes effect from the next connection, as for a tunnel.
struct ThroughEgress {
    inner: Arc<dyn RequestHandler>,
    egress: EgressName,
    environment: EnvironmentId,
    policy: SharedPolicy,
    egresses: Arc<Egresses>,
    env_log: Arc<EnvLog>,
}

impl ThroughEgress {
    /// Whether a request from `peer` to `host` may still go out through the egress.
    fn still_out(&self, peer: SocketAddr, host: &str) -> Result<(), Rejection> {
        let (egress, environment) = (&self.egress, &self.environment);
        let example = |event: Event| event.example(host.to_owned());
        let (now_of, granted) = {
            let policy = read(&self.policy);
            (
                policy.identify(peer.ip()).map(|e| e.id.clone()),
                policy
                    .check_egress(environment, egress, Timestamp::now())
                    .is_allowed(),
            )
        };
        if now_of.as_ref() != Some(environment) {
            info!(%environment, now = ?now_of, %peer, %host, %egress, "rejected: the address is another environment's since the connection was made");
            if let Some(now_of) = &now_of {
                self.env_log.record(
                    now_of,
                    example(
                        Event::refused(
                            What::Http,
                            Subject::Egress(egress.clone()),
                            "the connection was made for another environment",
                        )
                        .advice("connect again"),
                    ),
                );
            }
            return Err(forbidden(
                "this connection was made for another environment; connect again",
            ));
        }
        if !granted {
            info!(%environment, %host, %egress, "rejected: the egress is no longer granted to the environment");
            self.env_log.record(
                environment,
                example(Event::refused(
                    What::Http,
                    Subject::Egress(egress.clone()),
                    "not granted",
                )),
            );
            return Err(refused(format!(
                "egress {egress} is not granted to this environment any more, and the request does not go out another way"
            )));
        }
        let joined = matches!(self.egresses.way(egress), Way::Node(_));
        let status = self.egresses.current(egress);
        if joined && status.as_ref().is_some_and(|status| status.up) {
            return Ok(());
        }
        let error = match status {
            None => DialError::EgressNotConfigured(egress.clone()),
            Some(status) => DialError::EgressNotUp {
                egress: egress.clone(),
                reason: match (joined, status.reason) {
                    (false, _) => "its node is not on the tailnet".to_owned(),
                    (true, Some(reason)) => reason,
                    (true, None) => "it is not up".to_owned(),
                },
            },
        };
        warn!(%environment, %host, %egress, "rejected: {}", error.rejection().reason);
        let subject = DomainName::parse(host)
            .map(|name| Subject::host(name, None))
            .unwrap_or_else(|_| Subject::Egress(egress.clone()));
        self.env_log
            .record(environment, error.event(What::Http, subject));
        Err(error.rejection())
    }
}

#[async_trait::async_trait]
impl RequestHandler for ThroughEgress {
    async fn inspect(
        &self,
        peer: SocketAddr,
        host: &str,
        request: &mut http::request::Parts,
    ) -> Result<Inspection, Rejection> {
        self.still_out(peer, host)?;
        self.inner.inspect(peer, host, request).await
    }

    async fn inspect_body(
        &self,
        peer: SocketAddr,
        host: &str,
        request: &http::request::Parts,
        body: &bytes::Bytes,
    ) -> Result<(), Rejection> {
        self.inner.inspect_body(peer, host, request, body).await
    }

    async fn body_too_large(
        &self,
        peer: SocketAddr,
        host: &str,
        request: &http::request::Parts,
        limit: usize,
    ) -> Result<(), Rejection> {
        self.inner.body_too_large(peer, host, request, limit).await
    }

    async fn answered(
        &self,
        peer: SocketAddr,
        host: &str,
        request: &http::request::Parts,
        status: StatusCode,
    ) {
        self.inner.answered(peer, host, request, status).await;
    }

    async fn response(
        &self,
        peer: SocketAddr,
        host: &str,
        request: &http::request::Parts,
        status: StatusCode,
        body: &[u8],
    ) {
        self.inner.response(peer, host, request, status, body).await;
    }

    async fn response_unread(
        &self,
        peer: SocketAddr,
        host: &str,
        request: &http::request::Parts,
        status: StatusCode,
        reason: &str,
    ) {
        self.inner
            .response_unread(peer, host, request, status, reason)
            .await;
    }

    async fn failed(&self, peer: SocketAddr, host: &str, port: u16, failure: &UpstreamFailure) {
        self.inner.failed(peer, host, port, failure).await;
    }

    async fn upgraded(
        &self,
        peer: SocketAddr,
        host: &str,
        request: &http::request::Parts,
        protocol: &str,
    ) {
        self.inner.upgraded(peer, host, request, protocol).await;
    }

    fn switched_until(
        &self,
        peer: SocketAddr,
        host: &str,
        request: &http::request::Parts,
        protocol: &str,
    ) -> Option<mondenkind_http::SwitchedUntil> {
        self.inner.switched_until(peer, host, request, protocol)
    }
}

/// Checks each request of an intercepted connection against the policy, and puts the secrets
/// the grants inject into it.
///
/// The connection was allowed because some grant covers the host; each request must be
/// covered by one too, in method and path. This is the access log of intercepted hosts.
#[derive(Clone)]
pub struct PolicyRequestHandler {
    policy: SharedPolicy,
    /// The environment the connection was made for, when the handler is one connection's:
    /// a request whose address belongs to another environment by now is refused, rather
    /// than decided as that one's on a connection made as this one's.
    connection_of: Option<EnvironmentId>,
    github: Arc<Minter>,
    /// Where what became of the requests is noted, for the environments to read.
    env_log: Arc<EnvLog>,
    /// Google's credentials, pinned on the hosts the grants name.
    pinning: Arc<Pinning>,
    /// Signs the tokens `jwt` grants put into requests; none when ProxyBox issues none.
    jwt: Option<Arc<Jwt>>,
    /// Makes the access tokens of Google sign-ins that are injected.
    google: Option<Arc<Google>>,
    /// Makes the tokens of PagerDuty Apps and sign-ins that are injected.
    pagerduty: Option<Arc<Pagerduty>>,
    /// Makes the user tokens of Slack sign-ins that are injected.
    slack: Option<Arc<Slack>>,
    /// Makes the tokens of the cluster's service accounts that are injected.
    service_accounts: Option<Arc<ServiceAccounts>>,
    /// Where the addresses of Cloud SQL instances that the Admin API answers are learnt.
    cloudsql: Arc<crate::cloudsql::Addresses>,
    /// The turns request bodies take in memory while request rules judge them.
    body_slots: Arc<BodySlots>,
    /// Where connections switched to another protocol are kept, to be cut when a request
    /// rule comes to apply to them.
    tunnels: Arc<Tunnels>,
}

/// Put into a request's extensions when the pinning of Google's credentials looks at its
/// body, up to this size: request rules may have it read further.
#[derive(Clone, Copy, Debug)]
struct PinnedBody(usize);

/// The PagerDuty tokens put into a request, by secret: kept on the request, so that the
/// answer finds which token PagerDuty refused.
#[derive(Clone, Debug)]
struct PagerdutySent(Vec<(SecretRef, u64)>);

/// How one injected secret's value is to be obtained for a request: decided under the
/// policy lock, carried out after it.
#[derive(Clone, Debug)]
enum Plan {
    /// Read the file, or ask whoever supplies it.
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
    /// An access token acting as the person signed in to Google.
    Google {
        user: mondenkind_store::google::GoogleUser,
    },
    /// A token of a PagerDuty App, for the scopes the grant narrows it to.
    PagerdutyApp {
        app: mondenkind_store::pagerduty::PagerdutyApp,
        scopes: Vec<String>,
    },
    /// An access token acting as the person signed in to PagerDuty.
    PagerdutyUser {
        user: mondenkind_store::pagerduty::PagerdutyUser,
    },
    /// The user token of the person signed in to Slack: the one stored, or with token
    /// rotation one made from the refresh token.
    SlackUser {
        user: mondenkind_store::slack::SlackUser,
    },
    /// A token of a service account of the cluster ProxyBox runs in.
    ServiceAccount {
        account: mondenkind_store::KubernetesServiceAccount,
    },
    /// A stored value read already, for the pinning to judge it: put in as it is.
    Ready(crate::secrets::Secret),
}

/// Who writes a header, as planned.
enum Writer {
    /// A stored value, the secret at this place in [`Planned::secrets`]: read from its file
    /// or its sealed value, so it may be anything, a credential the pinning knows included.
    Stored(usize),
    /// A token made for the request (GitHub's, Google's, a JWT): never one the pinning
    /// learnt from Google's answers.
    Minted,
}

/// A request's uses, held back from the audit trail until the body the pinning watches is
/// judged too: a request refused for its body is not counted as having gone. Where request
/// rules judge the body, its being allowed is held back from the environment's log too: a
/// request they refuse is noted as refused alone.
#[derive(Clone)]
struct Uncounted {
    used: Vec<String>,
    /// Whether it was noted as allowed already.
    logged: bool,
}

/// The reason given where `Authorization` is not to take what ProxyBox would put in.
const NEEDS_RECOGNIZED: &str =
    "the request requires a GCP credential that ProxyBox recognizes for this environment";

/// Why a secret to be put into a request is unavailable when neither the definitions nor its
/// owner hold it, whatever it was. A sign-in comes first: storing one by hand is refused.
const NOT_HELD: &str = "neither the definitions nor its owner hold it (it was removed, or never stored); if it was a sign-in, its owner signs in again, and otherwise stores one with `mondenkind user secret put`";

/// What [`PolicyRequestHandler::inject`] puts into a request, as decided: one secret or
/// token for each header it fills, and the headers it is to replace.
pub(crate) struct Planned {
    /// When it was decided; the tokens made are made as of then.
    now: Timestamp,
    /// The secret chosen for each header, and those it was chosen over.
    secrets: Vec<(Injected, Plan, Vec<String>)>,
    /// The token chosen for each header no secret fills.
    tokens: Vec<(JwtInjected, JwtIdentity)>,
    /// The headers that carry something and that an injection is to replace.
    expected: Vec<String>,
}

impl Planned {
    fn nothing(now: Timestamp) -> Self {
        Self {
            now,
            secrets: Vec::new(),
            tokens: Vec::new(),
            expected: Vec::new(),
        }
    }

    /// Who is to write `header`, if anyone.
    fn writer(&self, header: &str) -> Option<Writer> {
        if let Some(index) = self
            .secrets
            .iter()
            .position(|(injected, _, _)| injected.injection.header().eq_ignore_ascii_case(header))
        {
            return Some(match self.secrets[index].1 {
                Plan::File(_) | Plan::Ready(_) => Writer::Stored(index),
                Plan::App { .. }
                | Plan::User { .. }
                | Plan::Google { .. }
                | Plan::PagerdutyApp { .. }
                | Plan::PagerdutyUser { .. }
                | Plan::SlackUser { .. }
                | Plan::ServiceAccount { .. } => Writer::Minted,
            });
        }
        self.tokens
            .iter()
            .any(|(token, _)| token.injection.header().eq_ignore_ascii_case(header))
            .then_some(Writer::Minted)
    }

    /// Whether what `header` carries is to be replaced, or taken out where nothing is
    /// written after all.
    fn replaces(&self, header: &str) -> bool {
        self.expected
            .iter()
            .any(|expected| expected.eq_ignore_ascii_case(header))
    }

    /// Whether what goes into `Authorization` is a person's Google sign-in: the secret
    /// chosen for it, over every other secret and token that wanted it.
    fn fills_authorization_with_google(&self) -> bool {
        self.secrets.iter().any(|(injected, plan, _)| {
            matches!(plan, Plan::Google { .. })
                && injected
                    .injection
                    .header()
                    .eq_ignore_ascii_case(http::header::AUTHORIZATION.as_str())
        })
    }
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
            connection_of: None,
            github,
            env_log: Arc::new(EnvLog::new()),
            pinning: Arc::new(Pinning::new(None)),
            jwt: None,
            google: None,
            pagerduty: None,
            slack: None,
            service_accounts: None,
            cloudsql: Arc::new(crate::cloudsql::Addresses::new()),
            body_slots: Arc::new(BodySlots::default()),
            tunnels: Arc::new(Tunnels::default()),
        }
    }

    /// Has request bodies that request rules judge take their turns among `slots`.
    pub fn with_body_slots(mut self, slots: Arc<BodySlots>) -> Self {
        self.body_slots = slots;
        self
    }

    /// Keeps the connections it has switched to another protocol among `tunnels`, to be cut
    /// when a request rule comes to apply to them.
    pub fn with_tunnels(mut self, tunnels: Arc<Tunnels>) -> Self {
        self.tunnels = tunnels;
        self
    }

    /// What applies request rules to its requests.
    fn checks(&self) -> request_rules::Checks<'_> {
        request_rules::Checks {
            policy: &self.policy,
            env_log: &self.env_log,
            slots: &self.body_slots,
        }
    }

    /// The handler of one connection, made for `environment`: its requests are decided as
    /// that environment's, or refused once their address belongs to another.
    pub fn for_connection_of(&self, environment: EnvironmentId) -> Self {
        Self {
            connection_of: Some(environment),
            ..self.clone()
        }
    }

    /// Learns the addresses of Cloud SQL instances the Admin API answers in `addresses`.
    pub fn with_cloudsql(mut self, addresses: Arc<crate::cloudsql::Addresses>) -> Self {
        self.cloudsql = addresses;
        self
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

    /// Has `google` make the access tokens of Google sign-ins that are injected.
    pub fn with_google(mut self, google: Arc<Google>) -> Self {
        self.google = Some(google);
        self
    }

    /// Has `pagerduty` make the tokens of PagerDuty Apps and sign-ins that are injected.
    pub fn with_pagerduty(mut self, pagerduty: Arc<Pagerduty>) -> Self {
        self.pagerduty = Some(pagerduty);
        self
    }

    /// Has `slack` make the user tokens of Slack sign-ins that are injected.
    pub fn with_slack(mut self, slack: Arc<Slack>) -> Self {
        self.slack = Some(slack);
        self
    }

    /// Has `accounts` make the tokens of the cluster's service accounts that are injected.
    pub fn with_service_accounts(mut self, accounts: Arc<ServiceAccounts>) -> Self {
        self.service_accounts = Some(accounts);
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

    /// Refuses a request that asks for a credential, by the placeholder, where nothing
    /// ProxyBox holds for the host is for it: no injection fills that header there, or what
    /// answers the placeholder is for other methods or paths, or nothing answers to what the
    /// placeholder says. Noted for the environment with what would help, which is not the
    /// placeholder: it was sent.
    fn nothing_to_put(
        &self,
        policy: &mondenkind_core::Policy,
        wanted: &Wanted,
        every: &[Held],
    ) -> Rejection {
        let Wanted {
            environment,
            name,
            method,
            path,
            header,
            asked,
        } = *wanted;
        let example = format!("{method} {path} with {header}");
        let subject = Subject::host(name.clone(), None);
        let for_header: Vec<&Held> = every
            .iter()
            .filter(|held| held.injection.header().eq_ignore_ascii_case(header))
            .collect();
        let Some(first) = for_header.first() else {
            // No injection fills this header on this host.
            let mut filled: Vec<&str> = Vec::new();
            for held in every {
                if !filled
                    .iter()
                    .any(|known| known.eq_ignore_ascii_case(held.injection.header()))
                {
                    filled.push(held.injection.header());
                }
            }
            let filled = filled.join(", ");
            self.env_log.record(
                environment,
                Event::refused(
                    What::Http,
                    subject,
                    "placeholder in a header ProxyBox does not fill here",
                )
                .example(example)
                .advice(format!(
                    "on this host ProxyBox fills {filled}, not {header}; send the placeholder there"
                )),
            );
            return refused(format!(
                "the request asks for a credential in {header}, which ProxyBox does not fill on this host; it fills {filled}"
            ));
        };
        // The header as the definitions spell it, not as the request happened to.
        let header = first.injection.header();
        let sets = sets_with_a_credential(policy, wanted);
        // What answers the placeholder, were it not for the method or the path. Each of
        // these is limited: one that is not would have been for this request.
        let asks = Carried::Asks(asked.clone());
        let mut limits: Vec<String> = for_header
            .iter()
            .filter(|held| answers(held, every, &asks, false))
            .filter_map(|held| held.injection.limits())
            .collect();
        limits.sort();
        limits.dedup();
        if !limits.is_empty() {
            let limits = limits.join("; ");
            let does = match asked {
                Asked::Plain => format!("fills {header}"),
                Asked::Named(_) => format!("answers `{asked}` in {header}"),
            };
            self.env_log.record(
                environment,
                Event::refused(
                    What::Http,
                    subject,
                    "no credential for this method or path",
                )
                .example(example)
                .advice(told(
                    format!("on this host ProxyBox {does} for {limits} only"),
                    &sets,
                    format!(
                        "not a matter of permission: leave {header} out if the request needs no credential, else tell the user"
                    ),
                )),
            );
            return refused(format!(
                "{method} {path}: ProxyBox has no credential for {header} on this request; on this host it {does} for {limits} only"
            ));
        }
        // Nothing here answers to what the placeholder says: the plain one first, then the
        // names.
        let mut names: Vec<Option<&str>> = for_header
            .iter()
            .map(|held| held.injection.name())
            .collect();
        names.sort();
        names.dedup();
        let answered: Vec<String> = names
            .into_iter()
            .map(|name| match name {
                None => format!("`{}`", Asked::Plain),
                Some(name) => format!("`{}`", Asked::Named(name.to_owned())),
            })
            .collect();
        let answered = answered.join(", ");
        self.env_log.record(
            environment,
            Event::refused(
                What::Http,
                subject,
                "no credential answers this placeholder",
            )
            .example(example)
            .advice(told(
                format!("on this host {header} answers to {answered}, not to `{asked}`"),
                &sets,
                "send one of those, or tell the user if another credential is needed".to_owned(),
            )),
        );
        refused(format!(
            "the request asks for `{asked}` in {header}; nothing ProxyBox holds for this host answers to it, only {answered}"
        ))
    }

    /// Refuses a request that carries the placeholder in a header for credentials where
    /// ProxyBox holds no credential for the host at all: nothing would take the
    /// placeholder's place, and it would go on to the origin as a credential.
    fn nothing_held(&self, policy: &mondenkind_core::Policy, wanted: &Wanted) -> Rejection {
        let Wanted {
            environment,
            name,
            method,
            path,
            header,
            ..
        } = *wanted;
        let sets = sets_with_a_credential(policy, wanted);
        self.env_log.record(
            environment,
            Event::refused(
                What::Http,
                Subject::host(name.clone(), None),
                "placeholder where ProxyBox holds no credential",
            )
            .example(format!("{method} {path} with {header}"))
            .advice(told(
                "ProxyBox holds no credential for this host here, and does not send the placeholder on".to_owned(),
                &sets,
                format!("leave {header} out if the request needs no credential, else tell the user"),
            )),
        );
        refused(format!(
            "the request asks for a credential in {header}, and ProxyBox holds none for {name} in this environment; the placeholder is not sent on"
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
        let planned = self.plan(peer, environment, name, request, relay, false)?;
        let used = self.put(peer, environment, name, request, planned).await?;
        self.count_used(environment, name, &used);
        Ok(used)
    }

    /// Puts on the audit trail, counted, what went into a request to `name`, once it is to
    /// go there; a secret in two headers of one request is one use.
    fn count_used(&self, environment: &EnvironmentId, name: &DomainName, used: &[String]) {
        if used.is_empty() {
            return;
        }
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

    /// A request whose body was looked at goes on: what went into it counted, and, where
    /// request rules judged its body, it is noted as allowed in the environment's log.
    fn went(&self, environment: &EnvironmentId, name: &DomainName, request: &http::request::Parts) {
        let Some(uncounted) = request.extensions.get::<Uncounted>() else {
            return;
        };
        self.count_used(environment, name, &uncounted.used);
        if !uncounted.logged {
            self.env_log.record(
                environment,
                Event::allowed(What::Http, Subject::host(name.clone(), None)),
            );
        }
    }

    /// Judges a request to a pinned host by what [`plan`](Self::plan) decided, before any
    /// token is minted or made for it: what the pinning will say of it as it is sent.
    /// `Authorization` goes on as it came, or is taken out, and is judged so; or ProxyBox
    /// writes it. A token made for the request is none the pinning knows, which knows only
    /// those made from the environment's own tokens: refused. A stored value may be one: it
    /// is read now, judged as it will be sent, and kept for [`put`](Self::put) to put in.
    async fn prejudge(
        &self,
        peer: SocketAddr,
        access: &Access,
        request: &http::request::Parts,
        planned: &mut Planned,
    ) -> Result<(), Rejection> {
        let (environment, name) = (&access.environment, &access.name);
        let (method, path) = (request.method.as_str(), request.uri.path());
        let authorization = http::header::AUTHORIZATION;
        let advice = injection_advice(name);
        let refused = |refusal| self.pin_refused(environment, name, method, path, refusal);
        let mut sent = http::Request::builder()
            .method(request.method.clone())
            .uri(request.uri.clone())
            .body(())
            .expect("parts of a request")
            .into_parts()
            .0;
        match planned.writer(authorization.as_str()) {
            Some(Writer::Minted) => Err(refused(crate::gcp::PinRefusal {
                reason: NEEDS_RECOGNIZED,
                advice,
            })),
            Some(Writer::Stored(index)) => {
                let (injected, plan, _) = &mut planned.secrets[index];
                let value = match plan {
                    Plan::File(spec) => {
                        let supplies = read(&self.policy).supplies().clone();
                        secrets::obtain(&injected.secret, spec, &supplies)
                            .await
                            .map_err(|e| {
                                self.unavailable(
                                    peer,
                                    environment,
                                    name,
                                    &injected.secret,
                                    e.to_string(),
                                    "secret is unavailable",
                                )
                            })?
                            .secret
                    }
                    Plan::Ready(value) => value.clone(),
                    _ => unreachable!("a stored value"),
                };
                sent.headers.insert(
                    &authorization,
                    self.header_value(environment, name, injected, &value)?,
                );
                // Why the pinning refuses it, said to whoever can change what is put in.
                self.pinning
                    .check(environment, name.as_str(), &sent, Timestamp::now())
                    .map_err(|refusal| {
                        refused(crate::gcp::PinRefusal {
                            reason: refusal.reason,
                            advice,
                        })
                    })?;
                *plan = Plan::Ready(value);
                Ok(())
            }
            None => {
                if !planned.replaces(authorization.as_str()) {
                    for value in request.headers.get_all(&authorization) {
                        sent.headers.append(&authorization, value.clone());
                    }
                }
                self.pinning
                    .check(environment, name.as_str(), &sent, Timestamp::now())
                    .map(|_| ())
                    .map_err(refused)
            }
        }
    }

    /// Refuses a request because `secret`'s value could not be had, noting why for the
    /// environment.
    fn unavailable(
        &self,
        peer: SocketAddr,
        environment: &EnvironmentId,
        name: &DomainName,
        secret: &SecretRef,
        error: String,
        reason: &str,
    ) -> Rejection {
        warn!(%environment, %peer, %name, %secret, %error, "rejected: an injected secret is unavailable");
        self.secret_failed(environment, secret, reason);
        // Most errors say so themselves.
        let says = format!("secret {secret} is unavailable: ");
        let why = error.strip_prefix(&says).unwrap_or(&error);
        bad_gateway(format!("{says}{why}"))
    }

    /// The value of the header `injected` fills, with `value` put in.
    fn header_value(
        &self,
        environment: &EnvironmentId,
        name: &DomainName,
        injected: &Injected,
        value: &crate::secrets::Secret,
    ) -> Result<HeaderValue, Rejection> {
        let mut header = HeaderValue::from_str(&injected.injection.render(value.expose()))
            .map_err(|_| {
                warn!(%environment, %name, secret = %injected.secret, "rejected: the secret's value cannot be sent as a header");
                self.secret_failed(environment, &injected.secret, "secret cannot be sent as a header");
                bad_gateway(format!(
                    "secret {} cannot be sent as a header value",
                    injected.secret
                ))
            })?;
        header.set_sensitive(true);
        Ok(header)
    }

    /// Decides what [`inject`](Self::inject) puts into `request`, under the policy's lock and
    /// without IO: which secret or token fills each header, and which headers that carry
    /// something are to be replaced. A request carrying what nothing here answers is
    /// refused now. Where `pinned` says Google's credentials are pinned on the host, a
    /// credential of the environment's own in `Authorization` that nothing fills is left to
    /// the pinning.
    fn plan(
        &self,
        peer: SocketAddr,
        environment: &EnvironmentId,
        name: &DomainName,
        request: &http::request::Parts,
        relay: bool,
        pinned: bool,
    ) -> Result<Planned, Rejection> {
        let now = Timestamp::now();
        // The headers that carry something and that some injection is to replace.
        let mut expected: Vec<String> = Vec::new();
        type Secrets = Vec<(Injected, Plan, Vec<String>)>;
        type Tokens = Vec<(JwtInjected, JwtIdentity)>;
        let (secrets, tokens): (Secrets, Tokens) = {
            let policy = self
                .policy
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let path = request.uri.path();
            let method = request.method.as_str();
            let all = policy.injections(environment, name, now);
            let all_tokens = policy.jwt_injections(environment, name, now);
            if all.is_empty() && all_tokens.is_empty() {
                // Nothing ProxyBox holds goes to this host from this environment, so a
                // placeholder in a header that carries credentials would go on to the origin
                // as one. The request asked for what is not there, and is told so.
                if !relay {
                    for header in CREDENTIAL_HEADERS {
                        let asked = match carried(request, header) {
                            Carried::Asks(asked) => asked,
                            // A placeholder all the same, whatever stands beside it.
                            Carried::Mixed => Asked::Plain,
                            Carried::Nothing | Carried::Own => continue,
                        };
                        info!(%environment, %peer, %name, method, path, header, %asked, "rejected: the request asks for a credential, and ProxyBox holds none for this host");
                        return Err(self.nothing_held(
                            &policy,
                            &Wanted {
                                environment,
                                name,
                                method,
                                path,
                                header,
                                asked: &asked,
                            },
                        ));
                    }
                }
                return Ok(Planned::nothing(now));
            }
            // Every header ProxyBox fills here, with a secret or with a token.
            let reads_account = |secret: &SecretRef| reads_account(&policy, secret);
            let every = held(&policy, &all, &all_tokens);
            // A host ProxyBox holds credentials for is used with those and no others. A
            // header that carries credentials goes on only as ProxyBox wrote it: replaced
            // whole by the injection that is for the request and answers what the header
            // asks, or, by an injection for every request, whatever the header says. Any
            // other is refused: a credential of the environment's own, with which it could
            // speak to the host under another account than the grant was given for, and a
            // placeholder that nothing answers, which would go on as a credential.
            if !relay {
                let mut credential_headers: Vec<String> = CREDENTIAL_HEADERS
                    .iter()
                    .map(|header| (*header).to_owned())
                    .collect();
                for held in &every {
                    let header = held.injection.header().to_ascii_lowercase();
                    if !credential_headers.contains(&header) {
                        credential_headers.push(header);
                    }
                }
                for header in credential_headers {
                    let carried = carried(request, &header);
                    if matches!(carried, Carried::Nothing) {
                        continue;
                    }
                    let filled = every.iter().any(|held| {
                        held.injection.header().eq_ignore_ascii_case(&header)
                            && held.injection.covers(method, path)
                            && answers(held, &every, &carried, false)
                    });
                    if filled {
                        // To be replaced: looked at again once everything is put in.
                        expected.push(header);
                        continue;
                    }
                    match &carried {
                        // It asks, and nothing ProxyBox holds is for this request: said
                        // apart from a credential of the environment's own, which is another
                        // mistake with another remedy.
                        Carried::Asks(asked) => {
                            info!(%environment, %peer, %name, method, path, header, %asked, "rejected: the request asks for a credential, and none ProxyBox holds is for it");
                            return Err(self.nothing_to_put(
                                &policy,
                                &Wanted {
                                    environment,
                                    name,
                                    method,
                                    path,
                                    header: &header,
                                    asked,
                                },
                                &every,
                            ));
                        }
                        // It asks, and not for one thing.
                        Carried::Mixed => {
                            info!(%environment, %peer, %name, method, path, header, "rejected: the header does not ask for one thing");
                            self.env_log.record(
                                environment,
                                Event::refused(
                                    What::Http,
                                    Subject::host(name.clone(), None),
                                    "a header that does not ask for one thing",
                                )
                                .example(format!("{method} {path} with {header}"))
                                .advice(format!(
                                    "send {header} once, with one placeholder: placeholders that differ, or one beside a value without, are answered by nothing"
                                )),
                            );
                            return Err(refused(format!(
                                "{header} does not ask for one thing: it carries placeholders that differ, or the placeholder beside a value without one; send it once, with one placeholder"
                            )));
                        }
                        Carried::Own | Carried::Nothing => {}
                    }
                    // Where Google's credentials are pinned, the pinning judges them: it lets
                    // through those made from the environment's own tokens, and nothing else.
                    // A path no injection is for (Cloud Storage beside Drive on
                    // www.googleapis.com) is used with those, as anywhere else pinned.
                    if pinned && header.eq_ignore_ascii_case(http::header::AUTHORIZATION.as_str()) {
                        continue;
                    }
                    // HTTP Basic is not looked into, so a placeholder a client put inside it
                    // was not read. Said apart: "send the placeholder" is no help to a client
                    // that did, as far as it knows.
                    let basic = request
                        .headers
                        .get_all(header.as_str())
                        .iter()
                        .any(is_basic);
                    warn!(%environment, %peer, %name, header, basic, "rejected: the request brings a credential of its own to a host ProxyBox holds credentials for");
                    let placeholder = mondenkind_api::INJECTED_PLACEHOLDER;
                    let (reason, advice, told) = if basic {
                        (
                            "a credential in HTTP Basic",
                            format!(
                                "ProxyBox adds the credential for this host and does not look into HTTP Basic, so a placeholder in it is not read; send `Bearer {placeholder}` in {header}, and tell the user if the tool can only send Basic"
                            ),
                            format!(
                                "the request brings a credential of its own in {header}: HTTP Basic is not looked into, so a placeholder in it is not read; this host is used with the credential ProxyBox adds, send the placeholder in the clear, `Bearer {placeholder}`"
                            ),
                        )
                    } else {
                        (
                            "brings a credential of its own",
                            format!(
                                "ProxyBox adds the credential for this host; send `{placeholder}` in {header} instead of one of your own"
                            ),
                            format!(
                                "the request brings a credential of its own in {header}; this host is used with the credential ProxyBox adds, send the placeholder {placeholder}"
                            ),
                        )
                    };
                    self.env_log.record(
                        environment,
                        Event::refused(What::Http, Subject::host(name.clone(), None), reason)
                            .example(format!("{} {} with {header}", request.method, path))
                            .advice(advice),
                    );
                    return Err(refused(told));
                }
            }
            // Injections limited to paths or to methods apply only there.
            let found: Vec<Injected> = all
                .iter()
                .filter(|injected| injected.injection.covers(method, path))
                .cloned()
                .collect();
            let mut found_tokens: Vec<JwtInjected> = all_tokens
                .iter()
                .filter(|token| token.injection.covers(method, path))
                .cloned()
                .collect();
            if found.is_empty() && found_tokens.is_empty() {
                return Ok(Planned::nothing(now));
            }
            let owner = policy.environment(environment).map(|env| env.owner.clone());
            let mut applicable = Vec::new();
            for injected in found {
                // A set may name a secret its owner has not stored, or has removed: a sign-in
                // ended with `user secret rm`, say. What it was is not known any more, so
                // what is said fits every kind.
                let Some(spec) = policy
                    .definitions()
                    .secret(&injected.secret.owner, &injected.secret.name)
                else {
                    warn!(%environment, %name, secret = %injected.secret, "rejected: neither the definitions nor its owner hold an injected secret");
                    self.env_log.record(
                        environment,
                        Event::failed(
                            What::Secret,
                            Subject::Secret(injected.secret.clone()),
                            "neither the definitions nor its owner hold the secret",
                        )
                        .advice(
                            "tell its owner: it was removed or never stored; if it was a sign-in, they sign in again, and otherwise store it",
                        ),
                    );
                    return Err(bad_gateway(format!(
                        "secret {} is unavailable: {NOT_HELD}",
                        injected.secret
                    )));
                };
                // Whether the request asks for this one, by what its header carries.
                let carried_here = carried(request, injected.injection.header());
                let asked_here = answers(
                    &Held {
                        injection: &injected.injection,
                        reads_account: reads_account(&injected.secret),
                    },
                    &every,
                    &carried_here,
                    relay,
                );
                let plan = match &spec.kind {
                    SecretKind::GithubOauthApp(_)
                    | SecretKind::GoogleOauthClient(_)
                    | SecretKind::SlackOauthApp(_) => {
                        // Refused when the definitions are applied; here only if a race let
                        // one through.
                        warn!(%environment, %name, secret = %injected.secret, "rejected: an OAuth client's secret is never injected");
                        self.secret_failed(
                            environment,
                            &injected.secret,
                            "secret is ProxyBox's own",
                        );
                        let why = match spec.kind {
                            SecretKind::GoogleOauthClient(_) => {
                                mondenkind_store::github::ScopeError::GoogleNotLent
                            }
                            SecretKind::SlackOauthApp(_) => {
                                mondenkind_store::github::ScopeError::SlackNotLent
                            }
                            _ => mondenkind_store::github::ScopeError::NotLent,
                        };
                        return Err(bad_gateway(format!(
                            "secret {} is unavailable: {why}",
                            injected.secret,
                        )));
                    }
                    // The sign-in's access token, for every request: what it may do is
                    // what the person allowed, narrowed by the set's `http`.
                    SecretKind::GoogleUser(user) => Plan::Google { user: user.clone() },
                    SecretKind::PagerdutyUser(user) => Plan::PagerdutyUser { user: user.clone() },
                    SecretKind::SlackUser(user) => Plan::SlackUser { user: user.clone() },
                    // The account's token, for every request: what it may do is what the
                    // cluster's RBAC lets the account, narrowed by the set's `http`.
                    SecretKind::KubernetesServiceAccount(account) => Plan::ServiceAccount {
                        account: account.clone(),
                    },
                    SecretKind::PagerdutyApp(app) => {
                        // Not asked for: the scope is not looked at.
                        if !asked_here {
                            continue;
                        }
                        // Checked when the definitions are applied and a request is made;
                        // here for an App whose scopes shrank since.
                        match app.narrow(&injected.scope) {
                            Ok(scopes) => Plan::PagerdutyApp {
                                app: app.clone(),
                                scopes,
                            },
                            Err(error) => {
                                warn!(%environment, %name, secret = %injected.secret, %error, "rejected: the grant's scope does not fit the PagerDuty App");
                                self.secret_failed(
                                    environment,
                                    &injected.secret,
                                    "the grant's scope does not fit the App",
                                );
                                return Err(bad_gateway(format!(
                                    "secret {} is unavailable: scope: {error}",
                                    injected.secret
                                )));
                            }
                        }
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
                        // Not asked for: no installation is looked for, and nothing is made
                        // of the placeholder on its account.
                        if !asked_here {
                            continue;
                        }
                        // A name after the placeholder is the account, unless it is the name
                        // this injection answers to. From the reading that decided the
                        // injection is asked for, and no other: what the header says is read
                        // once, over all of it.
                        let hint = match (&carried_here, injected.injection.name()) {
                            (Carried::Asks(Asked::Named(account)), None) => Some(account.as_str()),
                            _ => None,
                        };
                        let Some(installation) =
                            app.installation_for_grant(&injected.scope, name.as_str(), path, hint)
                        else {
                            // What the header carried is taken out below.
                            debug!(%environment, %name, path, secret = %injected.secret, "no installation for this request; nothing injected");
                            continue;
                        };
                        Plan::App {
                            spec: spec.clone(),
                            installation: installation.clone(),
                        }
                    }
                };
                // What applies only when asked for is left out when the request does not ask.
                if !asked_here {
                    debug!(%environment, %name, header = injected.injection.header(), secret = %injected.secret, "not injected: the request does not ask for it");
                    continue;
                }
                applicable.push((injected, plan));
            }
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
                let asked = answers(
                    &Held {
                        injection: &token.injection,
                        reads_account: false,
                    },
                    &every,
                    &carried(request, token.injection.header()),
                    relay,
                );
                if !asked {
                    debug!(%environment, %name, header = token.injection.header(), audience = %token.audience, "not injected: the request does not ask for it");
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
                        "tokens for several audiences want the same header and are limited alike; using the first by name"
                    );
                }
                // A header a secret wants too: the narrower of the two wins, and the secret
                // when they are alike.
                let rival = secrets.iter().position(|(injected, _, _)| {
                    injected
                        .injection
                        .header()
                        .eq_ignore_ascii_case(token.injection.header())
                });
                if let Some(rival) = rival {
                    let secret = &secrets[rival].0;
                    let (of_token, of_secret) =
                        (token.injection.narrowness(), secret.injection.narrowness());
                    // Worth a warning only where the rule decided, not the definitions.
                    if of_token == of_secret {
                        warn!(
                            %environment,
                            %name,
                            header = token.injection.header(),
                            audience = %token.audience,
                            secret = %secret.secret,
                            "a secret and a token want the same header and are limited alike; using the secret"
                        );
                    }
                    if of_token <= of_secret {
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
        Ok(Planned {
            now,
            secrets,
            tokens,
            expected,
        })
    }

    /// Carries out what [`plan`](Self::plan) decided for `request`: values read, tokens
    /// minted and made, headers written. The lock is not held while GitHub or Google is
    /// asked. Names what was used, for [`count_used`](Self::count_used) once the request is
    /// to go.
    async fn put(
        &self,
        peer: SocketAddr,
        environment: &EnvironmentId,
        name: &DomainName,
        request: &mut http::request::Parts,
        planned: Planned,
    ) -> Result<Vec<String>, Rejection> {
        let Planned {
            now,
            secrets: chosen,
            tokens,
            expected,
        } = planned;
        let mut used = Vec::new();
        let mut written: Vec<String> = Vec::new();
        let mut pagerduty_sent = Vec::new();
        for (injected, plan, others) in chosen {
            if !others.is_empty() {
                warn!(
                    %environment,
                    %name,
                    header = injected.injection.header(),
                    secret = %injected.secret,
                    instead_of = others.join(","),
                    "several secrets want the same header and are limited alike; using the owner's, else the first by name"
                );
            }
            let unavailable = |error: String, reason: &str| {
                self.unavailable(peer, environment, name, &injected.secret, error, reason)
            };
            let value = match plan {
                Plan::Ready(value) => value,
                Plan::File(spec) => {
                    let supplies = read(&self.policy).supplies().clone();
                    secrets::obtain(&injected.secret, &spec, &supplies)
                        .await
                        .map_err(|e| unavailable(e.to_string(), "secret is unavailable"))?
                        .secret
                }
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
                Plan::Google { user } => {
                    let Some(google) = &self.google else {
                        return Err(unavailable(
                            "this ProxyBox makes no Google access tokens".to_owned(),
                            "token could not be made",
                        ));
                    };
                    google
                        .access_token(&self.policy, &injected.secret, &user)
                        .await
                        .map_err(|e| unavailable(e.to_string(), "token could not be made"))?
                        .token
                }
                Plan::PagerdutyApp { app, scopes } => {
                    let pagerduty = self.pagerduty.as_ref().ok_or_else(|| {
                        unavailable(
                            "this ProxyBox makes no PagerDuty tokens".to_owned(),
                            "token could not be made",
                        )
                    })?;
                    let made = pagerduty
                        .app_token(&self.policy, &injected.secret, &app, &scopes)
                        .await
                        .map_err(|e| unavailable(e.to_string(), "token could not be made"))?;
                    pagerduty_sent.push((injected.secret.clone(), made.serial));
                    made.token
                }
                Plan::PagerdutyUser { user } => {
                    let pagerduty = self.pagerduty.as_ref().ok_or_else(|| {
                        unavailable(
                            "this ProxyBox makes no PagerDuty tokens".to_owned(),
                            "token could not be made",
                        )
                    })?;
                    let made = pagerduty
                        .user_token(&self.policy, &injected.secret, &user)
                        .await
                        .map_err(|e| unavailable(e.to_string(), "token could not be made"))?;
                    pagerduty_sent.push((injected.secret.clone(), made.serial));
                    made.token
                }
                Plan::SlackUser { user } => {
                    let slack = self.slack.as_ref().ok_or_else(|| {
                        unavailable(
                            "this ProxyBox makes no Slack user tokens".to_owned(),
                            "token could not be made",
                        )
                    })?;
                    slack
                        .user_token(&self.policy, &injected.secret, &user)
                        .await
                        .map_err(|e| unavailable(e.to_string(), "token could not be made"))?
                }
                Plan::ServiceAccount { account } => {
                    let accounts = self.service_accounts.as_ref().ok_or_else(|| {
                        unavailable(
                            "this ProxyBox makes no service account tokens".to_owned(),
                            "token could not be made",
                        )
                    })?;
                    accounts
                        .token(&account)
                        .await
                        .map_err(|e| unavailable(e.to_string(), "token could not be made"))?
                        .token
                }
            };
            let header = HeaderName::from_bytes(injected.injection.header().as_bytes())
                .map_err(|_| bad_gateway(format!("{}: invalid header name", injected.injection)))?;
            let value = self.header_value(environment, name, &injected, &value)?;
            if request.headers.insert(header, value).is_some() {
                debug!(%environment, %name, header = injected.injection.header(), "replaced the client's header");
            }
            written.push(injected.injection.header().to_owned());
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
            written.push(token.injection.header().to_owned());
            used.push(format!("jwt:{audience}"));
        }
        if !pagerduty_sent.is_empty() {
            request.extensions.insert(PagerdutySent(pagerduty_sent));
        }
        // A header that carried something and that an injection was to replace goes on only
        // as ProxyBox wrote it. Where nothing was put in after all (no installation of an App
        // is for the request), it is taken out, whatever it carried: the request goes on
        // without credentials, not with the placeholder as a bad one, nor with a credential
        // of the environment's own that an injection for every request was to replace.
        for header in expected {
            if written
                .iter()
                .any(|known| known.eq_ignore_ascii_case(&header))
            {
                continue;
            }
            if request.headers.remove(header.as_str()).is_some() {
                debug!(%environment, %name, header, "nothing was put in; the header is taken out and the request goes without credentials");
            }
        }
        Ok(used)
    }
}

/// What to do where `Authorization` on the pinned host `name` is not to take what ProxyBox
/// would put in. A google-user is named only where it would be let past the pinning.
fn injection_advice(name: &DomainName) -> &'static str {
    if crate::gcp::always_pinned(name.as_str()) {
        "ask the permission set owner to check the Authorization injection rule for this host; only this environment's GCP credentials may go there"
    } else {
        "ask the permission set owner to check the Authorization injection rule for this host; only this environment's GCP credentials, or a google-user, may go there"
    }
}

/// Whether `secret` is one of GitHub's, which read a name after the placeholder that is
/// nobody's as the account.
fn reads_account(policy: &crate::state::PersistentPolicy, secret: &SecretRef) -> bool {
    policy
        .definitions()
        .secret(&secret.owner, &secret.name)
        .is_some_and(|spec| {
            matches!(
                spec.kind,
                SecretKind::GithubApp(_) | SecretKind::GithubUser(_) | SecretKind::GithubToken
            )
        })
}

/// What the environment holds for a host: the injections of its secrets, `all`, and of its
/// tokens, `all_tokens`.
fn held<'a>(
    policy: &crate::state::PersistentPolicy,
    all: &'a [mondenkind_core::Injected],
    all_tokens: &'a [JwtInjected],
) -> Vec<Held<'a>> {
    all.iter()
        .map(|injected| Held {
            injection: &injected.injection,
            reads_account: reads_account(policy, &injected.secret),
        })
        .chain(all_tokens.iter().map(|token| Held {
            injection: &token.injection,
            reads_account: false,
        }))
        .collect()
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

/// An injection the environment holds for the host of a request.
struct Held<'a> {
    injection: &'a Injection,
    /// Whether its secret reads a name after the placeholder that is nobody's: GitHub's do,
    /// as the account.
    reads_account: bool,
}

/// What a request carries in a header that holds credentials.
enum Carried {
    /// The header is not there.
    Nothing,
    /// One thing asked for: every value of the header carries the placeholder, and every
    /// placeholder in them is the same.
    Asks(Asked),
    /// The placeholder, and not to one effect: placeholders that differ, or one beside a
    /// value that carries none. Nothing answers this, an injection for every request
    /// included: else a request could ask by a name and, with a second value beside it, be
    /// given something else where it was to be refused.
    Mixed,
    /// No placeholder at all: a credential of the environment's own, as far as can be told.
    /// HTTP Basic is always this, whatever is in it: it is not looked into.
    Own,
}

/// Whether a header value is an HTTP Basic credential, by its scheme alone: what is in it
/// is not looked at.
fn is_basic(value: &HeaderValue) -> bool {
    value
        .as_bytes()
        .split(|byte| matches!(byte, b' ' | b'\t'))
        .next()
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case(b"basic"))
}

/// What `request` carries in `header`: over every value of it, and every placeholder in
/// each, in the clear. Whatever is done about the header afterwards goes by this one
/// reading. A value with bytes in it that are no text is read all the same, for the
/// placeholder it may hold beside them.
fn carried(request: &http::request::Parts, header: &str) -> Carried {
    let mut asked: Option<Asked> = None;
    let mut without = false;
    for value in request.headers.get_all(header) {
        let found = Asked::all_in(&String::from_utf8_lossy(value.as_bytes()));
        without |= found.is_empty();
        for one in found {
            if asked.as_ref().is_some_and(|first| *first != one) {
                return Carried::Mixed;
            }
            asked = Some(one);
        }
    }
    match (asked, without) {
        (Some(_), true) => Carried::Mixed,
        (Some(asked), false) => Carried::Asks(asked),
        (None, true) => Carried::Own,
        (None, false) => Carried::Nothing,
    }
}

/// Whether `held` is for a request that carries `carried` in the header the injection
/// fills, `every` being all that the environment holds for the host. The limits to methods
/// and paths are asked apart.
fn answers(held: &Held, every: &[Held], carried: &Carried, relay: bool) -> bool {
    let injection = held.injection;
    // ProxyBox's own request, the MCP relay's, asks and says no name.
    if relay {
        return injection.name().is_none();
    }
    // One with a name: by its name alone.
    if injection.name().is_some() {
        return matches!(carried, Carried::Asks(asked) if injection.answers(asked));
    }
    match carried {
        Carried::Nothing | Carried::Own => injection.when() == InjectWhen::Always,
        Carried::Mixed => false,
        Carried::Asks(Asked::Plain) => true,
        // A name after the placeholder is for the injection that answers to it and for no
        // other, those for every request included: asked for by name, a credential is that
        // one or none. Only a name that is nobody's here is read otherwise, and only by a
        // secret of GitHub's, as the account.
        Carried::Asks(Asked::Named(name)) => {
            held.reads_account
                && !every.iter().any(|other| {
                    other
                        .injection
                        .header()
                        .eq_ignore_ascii_case(injection.header())
                        && other.injection.name() == Some(name.as_str())
                })
        }
    }
}

/// A request that asks for a credential: whose it is, where it goes, what it is, and what
/// it asks for in which header.
#[derive(Clone, Copy)]
struct Wanted<'a> {
    environment: &'a EnvironmentId,
    name: &'a DomainName,
    method: &'a str,
    path: &'a str,
    header: &'a str,
    asked: &'a Asked,
}

/// The permission sets the environment may ask for that hold what `wanted` asks: an
/// injection into that header of that host, for the method and the path, that answers the
/// placeholder.
fn sets_with_a_credential(policy: &mondenkind_core::Policy, wanted: &Wanted) -> Vec<String> {
    let Some(environment) = policy.environment(wanted.environment) else {
        return Vec::new();
    };
    let has_one = |injection: &Injection| {
        injection.covers_host(wanted.name)
            && injection.header().eq_ignore_ascii_case(wanted.header)
            && injection.covers(wanted.method, wanted.path)
            && injection.answers(wanted.asked)
    };
    let mut sets: Vec<String> = policy
        .requestable_sets(environment)
        .filter(|set| {
            set.secrets
                .iter()
                .flat_map(|parameter| parameter.inject.iter())
                .chain(
                    set.permissions
                        .iter()
                        .filter_map(mondenkind_core::Permission::jwt)
                        .flat_map(|access| access.inject.iter()),
                )
                .any(has_one)
        })
        .map(|set| set.id.to_string())
        .collect();
    sets.sort();
    sets
}

/// What an environment is told about a credential that is not there: the fact, then to ask
/// for a set that has one, where it may ask for one, and `otherwise` where it may not.
fn told(fact: String, sets: &[String], otherwise: String) -> String {
    match sets {
        [] => format!("{fact}; {otherwise}"),
        [set] => format!(
            "{fact}; the permission set `{set}` has one for this request: `mondenkind request --set {set}`"
        ),
        sets => format!(
            "{fact}; these permission sets have one for this request: {}; ask with `mondenkind request --set <name>`",
            sets.join(", ")
        ),
    }
}

/// One injection per header: the narrowest (one limited to paths over one for every path,
/// then one limited to methods over one for every method), then the environment owner's
/// secret over others', then the first by name. With it, the ones it was preferred to by
/// owner or name alone: where narrowness decided, the definitions said which, and there is
/// nothing to warn of. The same secret offered twice counts once.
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
                    std::cmp::Reverse(i.injection.narrowness()),
                    Some(&i.secret.owner) != owner,
                    &i.secret,
                )
            });
            candidates.dedup_by(|a, b| a.0.secret == b.0.secret);
            let chosen = candidates[0];
            let narrowness = chosen.0.injection.narrowness();
            let alike = candidates[1..]
                .iter()
                .filter(|(i, _)| i.injection.narrowness() == narrowness)
                .map(|(i, _)| i)
                .collect();
            (chosen, alike)
        })
        .collect()
}

/// One token per header: the narrowest, as for secrets, then the first by audience; with
/// the audiences it was preferred to by name alone. The same audience offered twice counts
/// once.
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
                (std::cmp::Reverse(a.injection.narrowness()), &a.audience)
                    .cmp(&(std::cmp::Reverse(b.injection.narrowness()), &b.audience))
            });
            candidates.dedup_by(|a, b| a.audience == b.audience);
            let mut candidates = candidates.into_iter();
            let chosen = candidates.next().expect("a header with a candidate");
            let narrowness = chosen.injection.narrowness();
            let alike = candidates
                .filter(|token| token.injection.narrowness() == narrowness)
                .map(|token| token.audience.to_string())
                .collect();
            (chosen, alike)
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
        match authorize_request(
            &self.policy,
            peer.ip(),
            self.connection_of.as_ref(),
            host,
            &method,
            &path,
        ) {
            Ok(access) => {
                // The request rules that apply to the host come on top of the grant: before
                // anything is put into the request for it.
                let rules = Applying::of(&read(&self.policy), &access.environment, &access.name);
                let ruled_body = if rules.is_empty() {
                    None
                } else {
                    self.checks()
                        .head(&access.environment, &access.name, request, &rules)
                        .await?
                };
                let now = Timestamp::now();
                let pinned =
                    read(&self.policy).pins_gcp_credentials(&access.environment, &access.name, now);
                // What goes on, as it will: the secret or token chosen for each header.
                let planned = self.plan(
                    peer,
                    &access.environment,
                    &access.name,
                    request,
                    false,
                    pinned,
                )?;
                // A person's Google sign-in that ProxyBox itself puts into `Authorization`
                // is no credential brought in from elsewhere: the request is not held to the
                // pinning, except where Google's credentials are made. Whatever the request
                // carried there is replaced by it.
                let signed_in = pinned
                    && !crate::gcp::always_pinned(access.name.as_str())
                    && planned.fills_authorization_with_google();
                let held = pinned && !signed_in;
                let mut planned = planned;
                // Any other request to a pinned host is judged before any token is made for
                // it, as far as what was decided tells...
                if held {
                    self.prejudge(peer, &access, request, &mut planned).await?;
                }
                let written_by_proxybox = planned
                    .writer(http::header::AUTHORIZATION.as_str())
                    .is_some();
                let injected = self
                    .put(peer, &access.environment, &access.name, request, planned)
                    .await?;
                // ...and as it goes on, by what it sends, as of now. What the judgement
                // watches (an exchange's body, the answer that makes a credential) is
                // watched.
                let inspection = if held {
                    self.pinning
                        .check(
                            &access.environment,
                            access.name.as_str(),
                            request,
                            Timestamp::now(),
                        )
                        .map_err(|refusal| {
                            let refusal = if written_by_proxybox {
                                crate::gcp::PinRefusal {
                                    reason: refusal.reason,
                                    advice: injection_advice(&access.name),
                                }
                            } else {
                                refusal
                            };
                            self.pin_refused(
                                &access.environment,
                                &access.name,
                                &method,
                                &path,
                                refusal,
                            )
                        })?
                } else if signed_in && crate::cloudsql::asks_for_a_certificate(request.uri.path()) {
                    // The sign-in takes the place of `Authorization` alone: the tokens a
                    // certificate's body would log in to a database with are the
                    // environment's, and judged as ever.
                    Inspection {
                        request_body: Some(crate::gcp::EXCHANGE_BODY_LIMIT),
                        response_body: None,
                    }
                } else {
                    Inspection::none()
                };
                // The body is read as far as both the pinning and the rules look at it.
                let inspection = match ruled_body {
                    None => inspection,
                    Some(ruled) => {
                        if let Some(pinned) = inspection.request_body {
                            request.extensions.insert(PinnedBody(pinned));
                        }
                        Inspection {
                            request_body: Some(
                                inspection
                                    .request_body
                                    .map_or(ruled, |pinned| pinned.max(ruled)),
                            ),
                            ..inspection
                        }
                    }
                };
                // Counted once it is to go: after its body is judged, where it is to be; and
                // noted as allowed then, where request rules judge it.
                let logged = ruled_body.is_none();
                if inspection.request_body.is_some() {
                    request.extensions.insert(Uncounted {
                        used: injected.clone(),
                        logged,
                    });
                } else {
                    self.count_used(&access.environment, &access.name, &injected);
                }
                if logged {
                    self.env_log.record(
                        &access.environment,
                        Event::allowed(What::Http, Subject::host(access.name.clone(), None)),
                    );
                }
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
            Err(denied @ AccessDenied::AnotherEnvironment) => {
                info!(%peer, %host, method, path, connection_of = ?self.connection_of, "rejected: {denied}");
                Err(forbidden(
                    "this connection was made for another environment; connect again",
                ))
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

    /// The body of an exchange at STS: only this environment's own tokens are exchanged. Of
    /// a request for a Cloud SQL certificate: it logs in with them alone.
    async fn inspect_body(
        &self,
        peer: SocketAddr,
        host: &str,
        request: &http::request::Parts,
        body: &bytes::Bytes,
    ) -> Result<(), Rejection> {
        let Some(environment) = read(&self.policy).identify(peer.ip()).map(|e| e.id.clone()) else {
            return Err(forbidden("unknown environment"));
        };
        let Ok(name) = DomainName::parse(host) else {
            return Ok(());
        };
        // The rules' judgement, where they are to judge it...
        self.checks()
            .body(&environment, &name, request, body)
            .await?;
        // ...and the pinning's, where it looks at it: always, unless the rules alone had the
        // body read, and within its own limit.
        let ruled = request.extensions.get::<request_rules::Judging>().is_some();
        match request.extensions.get::<PinnedBody>() {
            Some(PinnedBody(limit)) if body.len() > *limit => {
                return Err(Rejection::new(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    format!("the request body is looked at and must be under {limit} bytes"),
                ));
            }
            None if ruled => {
                self.went(&environment, &name, request);
                return Ok(());
            }
            _ => {}
        }
        let now = Timestamp::now();
        // The pinning looks at two bodies: a request for a Cloud SQL certificate's, and
        // otherwise an exchange's at STS.
        let judged = if crate::cloudsql::asks_for_a_certificate(request.uri.path()) {
            self.pinning.check_login_token(&environment, body, now)
        } else {
            self.pinning.check_exchange(&environment, body, now)
        };
        judged.map_err(|refusal| {
            self.pin_refused(
                &environment,
                &name,
                request.method.as_str(),
                request.uri.path(),
                refusal,
            )
        })?;
        self.went(&environment, &name, request);
        Ok(())
    }

    /// A body over what is read of it: sent on unseen when only rules that observe were to
    /// judge it; refused otherwise, as ever where the pinning looks at it.
    async fn body_too_large(
        &self,
        peer: SocketAddr,
        host: &str,
        request: &http::request::Parts,
        limit: usize,
    ) -> Result<(), Rejection> {
        let Some(environment) = read(&self.policy).identify(peer.ip()).map(|e| e.id.clone()) else {
            return Err(forbidden("unknown environment"));
        };
        let refused = || {
            Rejection::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                format!("the request body is looked at and must be under {limit} bytes"),
            )
        };
        let (Ok(name), true) = (
            DomainName::parse(host),
            request.extensions.get::<request_rules::Judging>().is_some(),
        ) else {
            return Err(refused());
        };
        self.checks()
            .body_too_large(&environment, &name, request, limit)?;
        if let Some(PinnedBody(limit)) = request.extensions.get::<PinnedBody>() {
            return Err(Rejection::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                format!("the request body is looked at and must be under {limit} bytes"),
            ));
        }
        self.went(&environment, &name, request);
        Ok(())
    }

    /// The status of an answer: a `401` to a request ProxyBox put a PagerDuty token into
    /// drops that token, for the next request to get a new one. The answer goes to the
    /// environment as it came, and the request is not sent again.
    async fn answered(
        &self,
        _peer: SocketAddr,
        _host: &str,
        request: &http::request::Parts,
        status: StatusCode,
    ) {
        if status != StatusCode::UNAUTHORIZED {
            return;
        }
        let (Some(pagerduty), Some(PagerdutySent(sent))) =
            (&self.pagerduty, request.extensions.get::<PagerdutySent>())
        else {
            return;
        };
        for (secret, serial) in sent {
            pagerduty.refused(secret, *serial);
        }
    }

    /// The answer of an exchange: the credential it carries is remembered as the
    /// environment's.
    async fn response(
        &self,
        peer: SocketAddr,
        host: &str,
        request: &http::request::Parts,
        status: StatusCode,
        body: &[u8],
    ) {
        let Some(environment) = read(&self.policy).identify(peer.ip()).map(|e| e.id.clone()) else {
            return;
        };
        let now = Timestamp::now();
        if let Some(crate::cloudsql::SettingsCall { project, instance }) =
            crate::cloudsql::settings_call(host, &request.method, request.uri.path())
        {
            // What every environment's connections are let through by is learnt from what
            // is surely Google's answer alone: one that came over TLS, from the host whose
            // certificate was checked.
            if request
                .extensions
                .get::<mondenkind_http::OverTls>()
                .is_some()
            {
                self.learn_cloudsql(&environment, &project, &instance, status, body, now);
            } else if status.is_success() {
                self.cloudsql_unlearnt(
                    &environment,
                    &project,
                    &instance,
                    "the settings came over plain HTTP, whose answer could be anybody's",
                    "ask for them over HTTPS; connections to the instance are refused until its address is learnt",
                );
            }
            return;
        }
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

    /// Noted in the environment's log, and counted on the audit trail, as an attempt of its
    /// own: from now on what goes over the connection is not seen, request by request.
    async fn upgraded(
        &self,
        peer: SocketAddr,
        host: &str,
        request: &http::request::Parts,
        protocol: &str,
    ) {
        let Some(environment) = read(&self.policy).identify(peer.ip()).map(|e| e.id.clone()) else {
            return;
        };
        let Ok(name) = DomainName::parse(host) else {
            return;
        };
        info!(
            %environment,
            %peer,
            %name,
            method = %request.method,
            path = request.uri.path(),
            protocol,
            "switched protocols; relayed unseen from now on"
        );
        self.env_log.record(
            &environment,
            Event::allowed(What::Upgrade, Subject::host(name, None)),
        );
    }

    /// Kept among the tunnels: cut when a request rule comes to apply to the host, and at
    /// once if one does already, having come to since the switch was asked for. One whose
    /// environment is not known any more, or whose host is no name, cannot be kept, and is
    /// ended at once: going on, it would be watched by nothing.
    fn switched_until(
        &self,
        peer: SocketAddr,
        host: &str,
        _request: &http::request::Parts,
        _protocol: &str,
    ) -> Option<mondenkind_http::SwitchedUntil> {
        let environment = read(&self.policy).identify(peer.ip()).map(|e| e.id.clone());
        let (Some(environment), Ok(name)) = (environment, DomainName::parse(host)) else {
            info!(%peer, %host, "ended a switched connection: its environment or host is not known");
            return Some(Box::pin(std::future::ready(())));
        };
        Some(self.tunnels.switched(&self.policy, environment, name))
    }
}

impl PolicyRequestHandler {
    /// Learns the addresses of an instance from the Admin API's answer of its settings, for
    /// connections to them to be let through for the environments granted the instance.
    /// Learnt whoever asked: Google's answer says what the addresses are, and who may
    /// connect to them is decided on each connection.
    fn learn_cloudsql(
        &self,
        environment: &EnvironmentId,
        project: &str,
        instance: &str,
        status: StatusCode,
        body: &[u8],
        now: Timestamp,
    ) {
        if !status.is_success() {
            return;
        }
        match crate::cloudsql::connect_settings(project, instance, body) {
            Ok((instance, addresses)) => {
                info!(%environment, %instance, addresses = ?addresses, "learnt where a Cloud SQL instance is");
                self.cloudsql.learn(&instance, &addresses, now);
            }
            Err(reason) => self.cloudsql_unlearnt(
                environment,
                project,
                instance,
                reason,
                "connections to the instance will be refused, its address unknown; ProxyBox's log has the details, tell the owner",
            ),
        }
    }

    /// Settings of an instance that taught nothing, for `reason`: said in the log and in the
    /// environment's, since its connections to the instance will be refused.
    fn cloudsql_unlearnt(
        &self,
        environment: &EnvironmentId,
        project: &str,
        instance: &str,
        reason: &'static str,
        advice: &'static str,
    ) {
        warn!(%environment, project, instance, reason, "the settings of a Cloud SQL instance were not learnt");
        if let Ok(name) = DomainName::parse(crate::cloudsql::ADMIN_HOST) {
            self.env_log.record(
                environment,
                Event::failed(What::Http, Subject::host(name, None), reason).advice(advice),
            );
        }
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

    use base64::Engine;

    use super::*;
    use crate::access::tests::{
        DEV_IP, STRANGER_IP, policy, policy_going_out, policy_with_dev_node,
    };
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
        fixture_on(policy(), a_answer, fail, hang).await
    }

    async fn fixture_on(
        policy: SharedPolicy,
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
            handler: PolicyConnectHandler::with_dial(policy, resolver, dial)
                .with_env_log(log.clone()),
            listener,
            dialed,
            log,
        }
    }

    /// A tailnet whose split DNS covers example.net and example.org: ProxyBox's node on it,
    /// by which names are known to live there, and the environments' nodes, with the node of
    /// `dev` up when `dev_node` says so. `db.example.net:5432` and `api.example.org:443` lead
    /// to the listeners.
    struct OnTheTailnet {
        tailnet: Arc<mondenkind_tailnet::fake::FakeTailnet>,
        names: Arc<PrivateNames>,
        nodes: Arc<Nodes>,
        db: TcpListener,
        api: TcpListener,
    }

    async fn on_the_tailnet(policy: &SharedPolicy, dev_node: bool) -> OnTheTailnet {
        use mondenkind_tailnet::{NodeConfig, Tailnet};

        let tailnet = Arc::new(mondenkind_tailnet::fake::FakeTailnet::new());
        tailnet.set_dns_suffixes(&["example.net", "example.org"]);
        let db = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        tailnet.add_service("db.example.net", 5432, db.local_addr().unwrap());
        let api = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        tailnet.add_service("api.example.org", 443, api.local_addr().unwrap());
        let own = tailnet
            .join(
                NodeConfig {
                    hostname: "proxybox".into(),
                    tags: vec!["tag:mondenkind".into()],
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
        let nodes = Arc::new(Nodes::new(
            tailnet.clone(),
            tailnet.clone(),
            crate::tailnet::EnvironmentTags::new("tag:mondenkind-env", "tag:mondenkind", []),
            "proxybox".to_owned(),
            policy.clone(),
        ));
        if dev_node {
            let wanted = Nodes::wanted(read(policy).definitions());
            let failed = nodes.sync(wanted).await;
            assert!(failed.is_empty(), "{failed:?}");
        }
        OnTheTailnet {
            tailnet,
            names: Arc::new(PrivateNames::new(own)),
            nodes,
            db,
            api,
        }
    }

    /// The entries of `dev`'s log with `outcome`.
    fn dev_entries(log: &EnvLog, outcome: crate::env_log::Outcome) -> Vec<crate::env_log::Entry> {
        log.entries(&EnvironmentId::new("dev").unwrap(), None)
            .into_iter()
            .filter(|entry| entry.outcome == outcome)
            .collect()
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
            egress: None,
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
        let mut stream = handler
            .dial(&Route::default(), "api.example.org", 443)
            .await
            .unwrap();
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
                            None,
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
            group_contacts: BTreeMap::new(),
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
            egress: BTreeMap::new(),
            request_rules: Vec::new(),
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
            google: None,
            pagerduty: None,
            slack: None,
            service_accounts: None,
            connection_of: None,
            cloudsql: Arc::new(crate::cloudsql::Addresses::new()),
            body_slots: Arc::new(BodySlots::default()),
            tunnels: Arc::new(Tunnels::default()),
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

    /// alice's `dev` holds sets whose injections are limited to methods. `tracker`: a token
    /// that reads and one that writes, each on request. `layered`: a token for everything
    /// and narrower ones beside it. `either`: one limited to a method and one limited to
    /// paths. `hooks`: a token ProxyBox signs, for `POST` alone. `rivals`: such a token and a
    /// secret that want one header. All but `tracker`'s are put in always.
    fn method_policy() -> (SharedPolicy, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "mondenkind-methods-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        for name in ["read", "write", "admin", "both"] {
            std::fs::write(dir.join(name), format!("{name}-value\n")).unwrap();
        }
        let text = format!(
            r#"
[permission_sets.tracker]
domains = ["tracker.example.org"]
secrets = ["read", "write"]
inject = [
  {{ secret = "read", domain = "tracker.example.org", header = "Authorization", format = "Bearer {{value}}", methods = ["GET", "HEAD"] }},
  {{ secret = "write", domain = "tracker.example.org", header = "Authorization", format = "Bearer {{value}}", methods = ["post"] }},
]

[permission_sets.layered]
domains = ["layered.example.org"]
secrets = ["read", "write", "admin", "both"]
inject = [
  {{ secret = "read", domain = "layered.example.org", header = "Authorization", format = "Any {{value}}", when = "always" }},
  {{ secret = "write", domain = "layered.example.org", header = "Authorization", format = "Post {{value}}", methods = ["POST"], when = "always" }},
  {{ secret = "admin", domain = "layered.example.org", header = "Authorization", format = "Admin {{value}}", paths = ["/admin/**"], when = "always" }},
  {{ secret = "both", domain = "layered.example.org", header = "Authorization", format = "AdminPost {{value}}", paths = ["/admin/**"], methods = ["POST"], when = "always" }},
]

[permission_sets.either]
domains = ["either.example.org"]
secrets = ["write", "admin"]
inject = [
  {{ secret = "write", domain = "either.example.org", header = "Authorization", format = "Post {{value}}", methods = ["POST"], when = "always" }},
  {{ secret = "admin", domain = "either.example.org", header = "Authorization", format = "Admin {{value}}", paths = ["/admin/**"], when = "always" }},
]

[permission_sets.hooks]
domains = ["hooks.example.org"]
jwt = [{{ audience = "hooks", inject = {{ domain = "hooks.example.org", header = "Authorization", format = "Bearer {{value}}", methods = ["POST"], when = "always" }} }}]

[permission_sets.rivals]
domains = ["rivals.example.org"]
secrets = ["read"]
inject = [{{ secret = "read", domain = "rivals.example.org", header = "Authorization", format = "Key {{value}}", when = "always" }}]
jwt = [{{ audience = "rivals", inject = {{ domain = "rivals.example.org", header = "Authorization", format = "Bearer {{value}}", methods = ["POST"], when = "always" }} }}]

[users.alice]
permission_sets = ["tracker", "layered", "either", "hooks", "rivals"]

[users.alice.secrets.read]
file = "{dir}/read"

[users.alice.secrets.write]
file = "{dir}/write"

[users.alice.secrets.admin]
file = "{dir}/admin"

[users.alice.secrets.both]
file = "{dir}/both"

[environments.dev]
owner = "user:alice"
addresses = ["{DEV_IP}/32"]
"#,
            dir = dir.display(),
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

    #[tokio::test]
    async fn an_injection_limited_to_methods_goes_into_those_alone() {
        let (policy, dir) = method_policy();
        let jwt = token_issuer(&dir);
        let env_log = Arc::new(EnvLog::new());
        let handler = PolicyRequestHandler::new(policy.clone(), minter())
            .with_env_log(env_log.clone())
            .with_jwt(jwt.clone());
        let peer = SocketAddr::from((DEV_IP, 40000));
        let with = |method: &str, path: &str, credential: &str| {
            let mut request = parts(method, path);
            request
                .headers
                .insert("authorization", credential.parse().unwrap());
            request
        };

        // The token that reads goes into what reads, the one that writes into what writes.
        for (method, value) in [
            ("GET", "Bearer read-value"),
            ("HEAD", "Bearer read-value"),
            ("POST", "Bearer write-value"),
        ] {
            let mut request = with(method, "/v1/items", "Bearer mondenkind-injected");
            handler
                .inspect(peer, "tracker.example.org", &mut request)
                .await
                .unwrap();
            assert_eq!(
                request.headers.get("authorization").unwrap(),
                value,
                "{method}"
            );
        }

        // A method neither is for: a request without credentials goes as it is.
        let mut request = parts("DELETE", "/v1/items/1");
        handler
            .inspect(peer, "tracker.example.org", &mut request)
            .await
            .unwrap();
        assert!(request.headers.is_empty());
        // One that asks, or brings a credential of its own, is refused: nothing would take
        // the placeholder's place, and the host is used with ProxyBox's credentials alone.
        // Each is told what it did: the one that asked, for which requests there is one.
        for (credential, problem) in [
            (
                "Bearer mondenkind-injected",
                "no credential for Authorization on this request; on this host it fills Authorization for GET,HEAD; POST only",
            ),
            ("Bearer mine", "credential of its own"),
        ] {
            let mut request = with("DELETE", "/v1/items/1", credential);
            let rejection = handler
                .inspect(peer, "tracker.example.org", &mut request)
                .await
                .unwrap_err();
            assert_eq!(rejection.status, StatusCode::FORBIDDEN, "{credential}");
            assert!(
                rejection.reason.contains(problem),
                "{credential}: {}",
                rejection.reason
            );
        }
        // The placeholder in a header nothing fills on this host: told where it goes.
        let mut request = parts("GET", "/v1/items");
        request
            .headers
            .insert("x-api-key", "mondenkind-injected".parse().unwrap());
        let rejection = handler
            .inspect(peer, "tracker.example.org", &mut request)
            .await
            .unwrap_err();
        assert_eq!(rejection.status, StatusCode::FORBIDDEN);
        assert!(
            rejection
                .reason
                .contains("does not fill on this host; it fills Authorization"),
            "{}",
            rejection.reason
        );
        // The environment reads each apart, with what to do about it.
        let refused: BTreeMap<String, Option<String>> = env_log
            .entries(&EnvironmentId::new("dev").unwrap(), None)
            .into_iter()
            .filter(|entry| entry.outcome == crate::env_log::Outcome::Refused)
            .map(|entry| (entry.reason.clone(), entry.advice.clone()))
            .collect();
        assert_eq!(
            refused.keys().collect::<Vec<_>>(),
            [
                "brings a credential of its own",
                "no credential for this method or path",
                "placeholder in a header ProxyBox does not fill here",
            ]
        );
        let advice = |reason: &str| refused[reason].clone().unwrap();
        assert!(
            advice("no credential for this method or path")
                .contains("fills Authorization for GET,HEAD; POST only"),
            "{refused:?}"
        );
        assert!(
            advice("placeholder in a header ProxyBox does not fill here")
                .contains("fills Authorization, not x-api-key"),
            "{refused:?}"
        );
        // Nor does a credential of one's own pass on a method an injection is for.
        let mut request = with("POST", "/v1/items", "Bearer mine");
        let rejection = handler
            .inspect(peer, "tracker.example.org", &mut request)
            .await
            .unwrap_err();
        assert_eq!(rejection.status, StatusCode::FORBIDDEN);

        // A token ProxyBox signs, for POST alone: there without asking, and nowhere else.
        let mut request = parts("POST", "/push");
        handler
            .inspect(peer, "hooks.example.org", &mut request)
            .await
            .unwrap();
        let value = request.headers.get("authorization").unwrap();
        let token = value.to_str().unwrap().strip_prefix("Bearer ").unwrap();
        let claims = jwt.issuer().verify(token, Timestamp::now()).unwrap();
        assert_eq!(claims["aud"], "hooks");
        let mut request = parts("GET", "/push");
        handler
            .inspect(peer, "hooks.example.org", &mut request)
            .await
            .unwrap();
        assert!(request.headers.is_empty());
    }

    #[tokio::test]
    async fn the_narrowest_injection_wins_the_header() {
        let (policy, dir) = method_policy();
        let jwt = token_issuer(&dir);
        let handler = PolicyRequestHandler::new(policy.clone(), minter()).with_jwt(jwt.clone());
        let peer = SocketAddr::from((DEV_IP, 40000));

        // One for everything, one for POST, one for /admin, one for POST on /admin: each
        // request gets the narrowest that is for it.
        for (method, path, value) in [
            ("GET", "/items", "Any read-value"),
            ("POST", "/items", "Post write-value"),
            ("DELETE", "/items", "Any read-value"),
            ("GET", "/admin/users", "Admin admin-value"),
            ("DELETE", "/admin/users", "Admin admin-value"),
            ("POST", "/admin/users", "AdminPost both-value"),
        ] {
            let mut request = parts(method, path);
            handler
                .inspect(peer, "layered.example.org", &mut request)
                .await
                .unwrap();
            assert_eq!(
                request.headers.get("authorization").unwrap(),
                value,
                "{method} {path}"
            );
        }

        // One limited to a method and one limited to paths, where both are for a request:
        // the paths decide. Where neither is, nothing is put in.
        for (method, path, value) in [
            ("POST", "/admin/users", Some("Admin admin-value")),
            ("POST", "/items", Some("Post write-value")),
            ("GET", "/admin/users", Some("Admin admin-value")),
            ("GET", "/items", None),
        ] {
            let mut request = parts(method, path);
            handler
                .inspect(peer, "either.example.org", &mut request)
                .await
                .unwrap();
            assert_eq!(
                request
                    .headers
                    .get("authorization")
                    .map(|value| value.to_str().unwrap()),
                value,
                "{method} {path}"
            );
        }

        // A secret and a token ProxyBox signs want one header: the secret, which is for
        // every method, gives way on the method the token is limited to.
        let mut request = parts("GET", "/items");
        handler
            .inspect(peer, "rivals.example.org", &mut request)
            .await
            .unwrap();
        assert_eq!(
            request.headers.get("authorization").unwrap(),
            "Key read-value"
        );
        let mut request = parts("POST", "/items");
        handler
            .inspect(peer, "rivals.example.org", &mut request)
            .await
            .unwrap();
        let value = request.headers.get("authorization").unwrap();
        let token = value.to_str().unwrap().strip_prefix("Bearer ").unwrap();
        let claims = jwt.issuer().verify(token, Timestamp::now()).unwrap();
        assert_eq!(claims["aud"], "rivals");
    }

    #[test]
    fn only_a_choice_by_owner_or_name_names_what_was_passed_over() {
        use mondenkind_core::{
            GroupId, JwtAudience, PermissionSetId, Provenance, SecretName, SecretRef, UserId,
        };
        let alice = Principal::User(UserId::new("alice").unwrap());
        let infra = Principal::Group(GroupId::new("infra").unwrap());
        let post = ["POST".to_owned()];
        let injection = |methods: Option<&[String]>| {
            Injection::from_parts_on("api.example.org", "Authorization", None, None, methods)
                .unwrap()
        };
        let injected = |owner: &Principal, secret: &str, methods: Option<&[String]>| {
            let injected = Injected {
                secret: SecretRef::new(owner.clone(), SecretName::new(secret).unwrap()),
                scope: Default::default(),
                injection: injection(methods),
                provenance: Provenance::Static {
                    permission_set: PermissionSetId::new("api").unwrap(),
                    principal: owner.clone(),
                },
            };
            (injected, ())
        };
        let names = |others: &[&Injected]| -> Vec<String> {
            others.iter().map(|i| i.secret.to_string()).collect()
        };

        // Narrowness decided, as the definitions say: nothing to warn of, though the owner's
        // own secret gave way to a group's.
        let found = [
            injected(&alice, "any", None),
            injected(&infra, "write", Some(&post)),
        ];
        let chosen = choose_injections(&found, Some(&alice));
        assert_eq!(chosen.len(), 1);
        assert_eq!(chosen[0].0.0.secret.to_string(), "group:infra/write");
        assert!(chosen[0].1.is_empty(), "{:?}", names(&chosen[0].1));

        // Alike: the owner's, and what it was preferred to is named.
        let found = [
            injected(&infra, "shared", None),
            injected(&alice, "token", None),
        ];
        let chosen = choose_injections(&found, Some(&alice));
        assert_eq!(chosen[0].0.0.secret.to_string(), "user:alice/token");
        assert_eq!(names(&chosen[0].1), ["group:infra/shared"]);

        // The same for tokens ProxyBox signs, by audience.
        let token = |audience: &str, methods: Option<&[String]>| JwtInjected {
            audience: JwtAudience::new(audience).unwrap(),
            injection: injection(methods),
        };
        let chosen = choose_tokens(vec![token("a", None), token("b", Some(&post))]);
        assert_eq!(chosen[0].0.audience.as_str(), "b");
        assert!(chosen[0].1.is_empty(), "{:?}", chosen[0].1);
        let chosen = choose_tokens(vec![token("b", None), token("a", None)]);
        assert_eq!(chosen[0].0.audience.as_str(), "a");
        assert_eq!(chosen[0].1, ["b"]);
    }

    /// alice's `dev` holds sets whose injections answer to names. `chat`: a bot's token for
    /// the placeholder by itself, a person's by the name `person`, and for `POST` alone by
    /// the name `admin`. `ambient`: the bot's token in every request, the person's by name.
    /// `named-only`: nothing but by name. `signed`: a secret, and by the name `jwt` a token
    /// ProxyBox signs. `inner`: the bot's token, and the person's by a name that holds the
    /// placeholder's own word. `bare`: a host that is looked into and that nothing is held for. It
    /// may ask for `chat-extra`, which has what answers to `extra` on the chat host and a
    /// credential for the bare one.
    fn named_policy() -> (SharedPolicy, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "mondenkind-named-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        for name in ["bot", "person"] {
            std::fs::write(dir.join(name), format!("{name}-value\n")).unwrap();
        }
        let text = format!(
            r#"
[permission_sets.chat]
domains = ["chat.example.org"]
secrets = ["bot", "person"]
inject = [
  {{ secret = "bot", domain = "chat.example.org", header = "Authorization", format = "Bearer {{value}}" }},
  {{ secret = "person", domain = "chat.example.org", header = "Authorization", format = "Bearer {{value}}", placeholder = "mondenkind-injected:person" }},
  {{ secret = "person", domain = "chat.example.org", header = "Authorization", format = "Admin {{value}}", placeholder = "mondenkind-injected:admin", methods = ["POST"] }},
]

[permission_sets.ambient]
domains = ["ambient.example.org"]
secrets = ["bot", "person"]
inject = [
  {{ secret = "bot", domain = "ambient.example.org", header = "Authorization", format = "Bearer {{value}}", when = "always" }},
  {{ secret = "person", domain = "ambient.example.org", header = "Authorization", format = "Bearer {{value}}", placeholder = "mondenkind-injected:person" }},
]

[permission_sets.named-only]
domains = ["named.example.org"]
secrets = ["person"]
inject = [{{ secret = "person", domain = "named.example.org", header = "Authorization", format = "Bearer {{value}}", placeholder = "mondenkind-injected:person" }}]

[permission_sets.signed]
domains = ["signed.example.org"]
secrets = ["bot"]
inject = [{{ secret = "bot", domain = "signed.example.org", header = "Authorization", format = "Key {{value}}" }}]
jwt = [{{ audience = "signed", inject = {{ domain = "signed.example.org", header = "Authorization", format = "Bearer {{value}}", placeholder = "mondenkind-injected:jwt" }} }}]

[permission_sets.inner]
domains = ["inner.example.org"]
secrets = ["bot", "person"]
inject = [
  {{ secret = "bot", domain = "inner.example.org", header = "Authorization", format = "Bearer {{value}}" }},
  {{ secret = "person", domain = "inner.example.org", header = "Authorization", format = "Bearer {{value}}", placeholder = "mondenkind-injected:via-mondenkind-injected" }},
]

[permission_sets.bare]
http = [{{ domain = "bare.example.org", methods = ["GET", "POST"] }}]

[permission_sets.chat-extra]
secrets = ["bot"]
inject = [
  {{ secret = "bot", domain = "chat.example.org", header = "Authorization", format = "Extra {{value}}", placeholder = "mondenkind-injected:extra" }},
  {{ secret = "bot", domain = "bare.example.org", header = "Authorization", format = "Bearer {{value}}" }},
]

[users.alice]
permission_sets = ["chat", "ambient", "named-only", "signed", "inner", "bare"]
requestable_permission_sets = ["chat-extra"]

[users.alice.secrets.bot]
file = "{dir}/bot"

[users.alice.secrets.person]
file = "{dir}/person"

[environments.dev]
owner = "user:alice"
addresses = ["{DEV_IP}/32"]
"#,
            dir = dir.display(),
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

    /// Sends `request` to `host` as `dev` would: what the origin would see in
    /// `Authorization`, or why ProxyBox refuses.
    async fn sent(
        handler: &PolicyRequestHandler,
        host: &str,
        mut request: http::request::Parts,
    ) -> Result<Option<String>, String> {
        let peer = SocketAddr::from((DEV_IP, 40000));
        match handler.inspect(peer, host, &mut request).await {
            Ok(_) => Ok(request
                .headers
                .get("authorization")
                .map(|value| value.to_str().unwrap().to_owned())),
            Err(rejection) => {
                assert_eq!(
                    rejection.status,
                    StatusCode::FORBIDDEN,
                    "{}",
                    rejection.reason
                );
                Err(rejection.reason)
            }
        }
    }

    #[test]
    fn the_placeholder_is_one_word_everywhere() {
        assert_eq!(
            mondenkind_core::PLACEHOLDER,
            mondenkind_api::INJECTED_PLACEHOLDER
        );
    }

    #[tokio::test]
    async fn a_request_asks_for_a_credential_by_name() {
        let (policy, dir) = named_policy();
        let jwt = token_issuer(&dir);
        let env_log = Arc::new(EnvLog::new());
        let handler = PolicyRequestHandler::new(policy.clone(), minter())
            .with_env_log(env_log.clone())
            .with_jwt(jwt.clone());
        let with = |method: &str, credential: Option<&str>| {
            let mut request = parts(method, "/v1/items");
            if let Some(credential) = credential {
                request
                    .headers
                    .insert("authorization", credential.parse().unwrap());
            }
            request
        };
        let plain = "Bearer mondenkind-injected";
        let person = "Bearer mondenkind-injected:person";
        // What the origin sees in Authorization, or a part of why the request is refused.
        type Outcome<'a> = Result<Option<&'a str>, &'a str>;
        type Case<'a> = (&'a str, &'a str, Option<&'a str>, Outcome<'a>);
        let cases: &[Case] = &[
            // The placeholder by itself is the bot's; a name is that name's and no other's.
            (
                "chat.example.org",
                "GET",
                Some(plain),
                Ok(Some("Bearer bot-value")),
            ),
            (
                "chat.example.org",
                "GET",
                Some(person),
                Ok(Some("Bearer person-value")),
            ),
            (
                "chat.example.org",
                "POST",
                Some("Bearer mondenkind-injected:admin"),
                Ok(Some("Admin person-value")),
            ),
            // Beside something else: replaced whole.
            (
                "chat.example.org",
                "GET",
                Some("sk-mine mondenkind-injected:person"),
                Ok(Some("Bearer person-value")),
            ),
            // Nothing asked, nothing put in.
            ("chat.example.org", "GET", None, Ok(None)),
            // A name that is answered to, on another method.
            (
                "chat.example.org",
                "GET",
                Some("Bearer mondenkind-injected:admin"),
                Err(
                    "on this host it answers `mondenkind-injected:admin` in Authorization for POST only",
                ),
            ),
            // A name nobody answers to: refused, and not given the bot's token in its place.
            (
                "chat.example.org",
                "GET",
                Some("Bearer mondenkind-injected:nobody"),
                Err(
                    "asks for `mondenkind-injected:nobody` in Authorization; nothing ProxyBox holds for this host answers to it, only `mondenkind-injected`, `mondenkind-injected:admin`, `mondenkind-injected:person`",
                ),
            ),
            (
                "chat.example.org",
                "GET",
                Some("Bearer mine"),
                Err("credential of its own"),
            ),
            // A token for every request goes into every request, whatever it brings ...
            (
                "ambient.example.org",
                "GET",
                None,
                Ok(Some("Bearer bot-value")),
            ),
            (
                "ambient.example.org",
                "GET",
                Some(plain),
                Ok(Some("Bearer bot-value")),
            ),
            (
                "ambient.example.org",
                "GET",
                Some("Bearer mine"),
                Ok(Some("Bearer bot-value")),
            ),
            // ... but not into one that asks by name: that gets the name's, or nothing.
            (
                "ambient.example.org",
                "GET",
                Some(person),
                Ok(Some("Bearer person-value")),
            ),
            (
                "ambient.example.org",
                "GET",
                Some("Bearer mondenkind-injected:nobody"),
                Err("answers to it, only `mondenkind-injected`, `mondenkind-injected:person`"),
            ),
            // Where everything has a name, the placeholder by itself is answered by nothing.
            (
                "named.example.org",
                "GET",
                Some(person),
                Ok(Some("Bearer person-value")),
            ),
            (
                "named.example.org",
                "GET",
                Some(plain),
                Err(
                    "asks for `mondenkind-injected` in Authorization; nothing ProxyBox holds for this host answers to it, only `mondenkind-injected:person`",
                ),
            ),
            ("named.example.org", "GET", None, Ok(None)),
            // A secret for the placeholder by itself, beside a token ProxyBox signs by name.
            (
                "signed.example.org",
                "GET",
                Some(plain),
                Ok(Some("Key bot-value")),
            ),
            (
                "signed.example.org",
                "GET",
                Some("Bearer mondenkind-injected:other"),
                Err("only `mondenkind-injected`, `mondenkind-injected:jwt`"),
            ),
            // A name may hold the placeholder's own word: it is one name, not a second
            // placeholder beside the first.
            (
                "inner.example.org",
                "GET",
                Some("Bearer mondenkind-injected:via-mondenkind-injected"),
                Ok(Some("Bearer person-value")),
            ),
        ];
        for (host, method, credential, expected) in cases.iter().copied() {
            let got = sent(&handler, host, with(method, credential)).await;
            match (&got, expected) {
                (Ok(got), Ok(expected)) => {
                    assert_eq!(got.as_deref(), expected, "{host} {method} {credential:?}")
                }
                (Err(reason), Err(part)) => {
                    assert!(
                        reason.contains(part),
                        "{host} {method} {credential:?}: {reason}"
                    )
                }
                _ => panic!("{host} {method} {credential:?}: {got:?}"),
            }
        }

        // What a header asks is read whatever else is in the value, bytes that are no text
        // included: a name nobody answers to is refused so too, and is not taken for a
        // credential of the environment's own, which the token for every request would
        // replace.
        for value in [
            b"Bearer mondenkind-injected:nobody\xff".to_vec(),
            b"\xffBearer mondenkind-injected:nobody".to_vec(),
        ] {
            let mut request = with("GET", None);
            request
                .headers
                .insert("authorization", HeaderValue::from_bytes(&value).unwrap());
            let refused = sent(&handler, "ambient.example.org", request)
                .await
                .unwrap_err();
            assert!(
                refused.contains("asks for `mondenkind-injected:nobody` in Authorization"),
                "{}: {refused}",
                String::from_utf8_lossy(&value)
            );
        }

        // HTTP Basic is not looked into. A credential in it is the environment's own
        // whatever it holds, the placeholder included, as the password or as the user name,
        // with a name or without: nothing in it asks. Where the host's credentials wait to
        // be asked for it is refused, and told that Basic is not read; where one goes into
        // every request it is replaced by that one, as any credential is.
        for text in [
            "x:mondenkind-injected",
            "x:mondenkind-injected:person",
            "mondenkind-injected:",
            "mondenkind-injected:person:",
            "mondenkind-injected:x-oauth-basic",
            "alice:hunter2",
        ] {
            let encoded = base64::engine::general_purpose::STANDARD.encode(text);
            for scheme in ["Basic", "BASIC", "basic"] {
                let credential = format!("{scheme} {encoded}");
                let refused = sent(&handler, "chat.example.org", with("GET", Some(&credential)))
                    .await
                    .unwrap_err();
                assert!(
                    refused.contains(
                        "credential of its own in authorization: HTTP Basic is not looked into"
                    ),
                    "{scheme} of {text}: {refused}"
                );
                assert_eq!(
                    sent(
                        &handler,
                        "ambient.example.org",
                        with("GET", Some(&credential))
                    )
                    .await,
                    Ok(Some("Bearer bot-value".to_owned())),
                    "{scheme} of {text}"
                );
            }
        }
        let entry = env_log
            .entries(&EnvironmentId::new("dev").unwrap(), None)
            .into_iter()
            .find(|entry| entry.reason == "a credential in HTTP Basic")
            .unwrap();
        assert_eq!(entry.outcome, crate::env_log::Outcome::Refused);
        assert_eq!(
            entry.advice.as_deref(),
            Some(
                "ProxyBox adds the credential for this host and does not look into HTTP Basic, so a placeholder in it is not read; send `Bearer mondenkind-injected` in authorization, and tell the user if the tool can only send Basic"
            )
        );

        // By the name `jwt`, the token ProxyBox signs.
        let got = sent(
            &handler,
            "signed.example.org",
            with("GET", Some("Bearer mondenkind-injected:jwt")),
        )
        .await
        .unwrap()
        .unwrap();
        let claims = jwt
            .issuer()
            .verify(got.strip_prefix("Bearer ").unwrap(), Timestamp::now())
            .unwrap();
        assert_eq!(claims["aud"], "signed");

        // The header sent twice. What it asks is read over both values, and it asks for one
        // thing or the request is refused: a name nobody answers to is not given the token
        // for every request because something else is said beside it.
        let twice = |first: &str, second: &str| {
            let mut request = with("GET", Some(first));
            request
                .headers
                .append("authorization", second.parse().unwrap());
            request
        };
        let nobody = "Bearer mondenkind-injected:nobody";
        for (host, first, second) in [
            ("chat.example.org", plain, person),
            ("ambient.example.org", nobody, "Bearer mine"),
            ("ambient.example.org", "Bearer mine", nobody),
            ("ambient.example.org", nobody, plain),
            ("ambient.example.org", plain, nobody),
            ("ambient.example.org", person, "Bearer mine"),
        ] {
            let refused = sent(&handler, host, twice(first, second))
                .await
                .unwrap_err();
            assert!(
                refused.contains("does not ask for one thing"),
                "{host}: {first} / {second}: {refused}"
            );
        }
        // And within one value: every placeholder in it is read, not the first alone.
        let refused = sent(
            &handler,
            "ambient.example.org",
            with(
                "GET",
                Some("Bearer mondenkind-injected, Bearer mondenkind-injected:nobody"),
            ),
        )
        .await
        .unwrap_err();
        assert!(refused.contains("does not ask for one thing"), "{refused}");
        assert!(
            env_log
                .entries(&EnvironmentId::new("dev").unwrap(), None)
                .iter()
                .any(
                    |entry| entry.reason == "a header that does not ask for one thing"
                        && entry.outcome == crate::env_log::Outcome::Refused
                ),
        );
        // The same thing asked twice is one thing asked. And where no value asks, the token
        // for every request takes the place of them all, as it always did.
        let peer = SocketAddr::from((DEV_IP, 40000));
        for (first, second, value) in [
            (person, person, "Bearer person-value"),
            ("Bearer mine", "Bearer other", "Bearer bot-value"),
        ] {
            let mut request = twice(first, second);
            handler
                .inspect(peer, "ambient.example.org", &mut request)
                .await
                .unwrap();
            let values: Vec<&str> = request
                .headers
                .get_all("authorization")
                .iter()
                .map(|value| value.to_str().unwrap())
                .collect();
            assert_eq!(values, [value], "{first} / {second}");
        }

        // ProxyBox's own requests, the MCP relay's, say no name: what answers to one is not
        // theirs.
        let peer = SocketAddr::from((DEV_IP, 40000));
        let dev = EnvironmentId::new("dev").unwrap();
        for (host, used, value) in [
            (
                "chat.example.org",
                vec!["user:alice/bot"],
                Some("Bearer bot-value"),
            ),
            ("named.example.org", vec![], None),
        ] {
            let mut request = parts("POST", "/mcp");
            let got = handler
                .inject(
                    peer,
                    &dev,
                    &DomainName::parse(host).unwrap(),
                    &mut request,
                    true,
                )
                .await
                .unwrap();
            assert_eq!(got, used, "{host}");
            assert_eq!(
                request
                    .headers
                    .get("authorization")
                    .map(|value| value.to_str().unwrap()),
                value,
                "{host}"
            );
        }
    }

    #[tokio::test]
    async fn a_placeholder_nothing_answers_is_not_sent_on() {
        let (policy, _dir) = named_policy();
        let env_log = Arc::new(EnvLog::new());
        let handler =
            PolicyRequestHandler::new(policy.clone(), minter()).with_env_log(env_log.clone());
        let with = |header: &str, value: &str| {
            let mut request = parts("GET", "/v1/items");
            request.headers.insert(
                HeaderName::from_bytes(header.as_bytes()).unwrap(),
                value.parse().unwrap(),
            );
            request
        };

        // A host that is looked into and that nothing is held for: the placeholder would
        // go on to the origin as a credential, so the request is refused, by any name.
        for (header, value) in [
            ("authorization", "Bearer mondenkind-injected"),
            ("x-api-key", "mondenkind-injected:person"),
        ] {
            let refused = sent(&handler, "bare.example.org", with(header, value))
                .await
                .unwrap_err();
            assert!(
                refused.contains("ProxyBox holds none for bare.example.org in this environment"),
                "{header}: {refused}"
            );
        }
        // What is no placeholder is not ProxyBox's to judge there, and neither is the
        // placeholder in a header that is not for credentials.
        assert_eq!(
            sent(
                &handler,
                "bare.example.org",
                with("authorization", "Bearer mine")
            )
            .await,
            Ok(Some("Bearer mine".to_owned()))
        );
        assert_eq!(
            sent(&handler, "bare.example.org", parts("GET", "/v1/items")).await,
            Ok(None)
        );
        assert_eq!(
            sent(
                &handler,
                "bare.example.org",
                with("x-other", "mondenkind-injected")
            )
            .await,
            Ok(None)
        );
        // Nor is HTTP Basic, which is not looked into: what is in it goes on as it is, a
        // placeholder included, for the origin to refuse.
        let basic = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("x:mondenkind-injected")
        );
        assert_eq!(
            sent(&handler, "bare.example.org", with("authorization", &basic)).await,
            Ok(Some(basic.clone()))
        );
        // The relay's own requests are not the environment's to fill with placeholders.
        let peer = SocketAddr::from((DEV_IP, 40000));
        let dev = EnvironmentId::new("dev").unwrap();
        let mut request = with("authorization", "Bearer mondenkind-injected");
        let used = handler
            .inject(
                peer,
                &dev,
                &DomainName::parse("bare.example.org").unwrap(),
                &mut request,
                true,
            )
            .await
            .unwrap();
        assert!(used.is_empty());

        // A name that a set the environment may ask for answers to.
        let refused = sent(
            &handler,
            "chat.example.org",
            with("authorization", "Bearer mondenkind-injected:extra"),
        )
        .await
        .unwrap_err();
        assert!(
            refused.contains("nothing ProxyBox holds for this host answers to it"),
            "{refused}"
        );

        // The environment reads what to do: here, which set to ask for.
        let advice: BTreeMap<String, String> = env_log
            .entries(&dev, None)
            .into_iter()
            .filter(|entry| entry.outcome == crate::env_log::Outcome::Refused)
            .map(|entry| (entry.reason.clone(), entry.advice.clone().unwrap()))
            .collect();
        assert_eq!(
            advice.keys().collect::<Vec<_>>(),
            [
                "no credential answers this placeholder",
                "placeholder where ProxyBox holds no credential",
            ]
        );
        assert_eq!(
            advice["no credential answers this placeholder"],
            "on this host Authorization answers to `mondenkind-injected`, `mondenkind-injected:admin`, `mondenkind-injected:person`, not to `mondenkind-injected:extra`; the permission set `chat-extra` has one for this request: `mondenkind request --set chat-extra`"
        );
        // The second refusal on the bare host asked by a name the set does not answer to,
        // so nothing is named for it; the first was told of the set.
        assert_eq!(
            advice["placeholder where ProxyBox holds no credential"],
            "ProxyBox holds no credential for this host here, and does not send the placeholder on; leave x-api-key out if the request needs no credential, else tell the user"
        );
        let refused = sent(
            &handler,
            "bare.example.org",
            with("authorization", "Bearer mondenkind-injected"),
        )
        .await
        .unwrap_err();
        assert!(refused.contains("holds none"), "{refused}");
        let entry = env_log
            .entries(&dev, None)
            .into_iter()
            .find(|entry| entry.reason == "placeholder where ProxyBox holds no credential")
            .unwrap();
        assert_eq!(
            entry.advice.as_deref(),
            Some(
                "ProxyBox holds no credential for this host here, and does not send the placeholder on; the permission set `chat-extra` has one for this request: `mondenkind request --set chat-extra`"
            )
        );
    }

    #[tokio::test]
    async fn a_name_an_injection_answers_to_is_not_read_as_an_account() {
        let (seen, base) = crate::github::tests::fake_github().await;
        let key = std::env::temp_dir().join(format!(
            "mondenkind-http-gh-named-{}.pem",
            std::process::id()
        ));
        std::fs::write(&key, crate::github::tests::KEY).unwrap();
        let bot = std::env::temp_dir().join(format!(
            "mondenkind-http-gh-named-{}.bot",
            std::process::id()
        ));
        std::fs::write(&bot, "bot-token\n").unwrap();
        let handler = PolicyRequestHandler {
            policy: app_policy_scoped(&key, None, mondenkind_core::Scope::new(), Some(&bot)),
            github: Arc::new(crate::github::tests::test_minter().with_api_base(base)),
            env_log: Arc::new(EnvLog::new()),
            pinning: Arc::new(Pinning::new(None)),
            jwt: None,
            google: None,
            pagerduty: None,
            slack: None,
            service_accounts: None,
            connection_of: None,
            cloudsql: Arc::new(crate::cloudsql::Addresses::new()),
            body_slots: Arc::new(BodySlots::default()),
            tunnels: Arc::new(Tunnels::default()),
        };
        let graphql = |credential: &str| {
            let mut request = parts("POST", "/graphql");
            request
                .headers
                .insert("authorization", credential.parse().unwrap());
            request
        };

        // `bot` is a name here: the secret that answers to it, and no installation is
        // looked for under an account called `bot`.
        assert_eq!(
            sent(
                &handler,
                "api.github.com",
                graphql("Bearer mondenkind-injected:bot")
            )
            .await,
            Ok(Some("Bearer bot-token".to_owned()))
        );
        // `acme` is nobody's name, so it is the account, as it was: read from the same
        // reading of the header that decided the App is asked.
        assert_eq!(
            sent(
                &handler,
                "api.github.com",
                graphql("Bearer mondenkind-injected:acme")
            )
            .await,
            Ok(Some("Bearer ghs_test_1".to_owned()))
        );
        // HTTP Basic is not looked into, so nothing in it is a placeholder or an account:
        // what git sends there is a credential of its own, which the App's token, being for
        // every request, replaces. The account is the one the path names ...
        let in_basic = |text: &str| {
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(text)
            )
        };
        for text in [
            "x-access-token:mondenkind-injected",
            "mondenkind-injected:x-oauth-basic",
        ] {
            let mut request = parts("GET", "/repos/acme/x/issues");
            request
                .headers
                .insert("authorization", in_basic(text).parse().unwrap());
            assert_eq!(
                sent(&handler, "api.github.com", request).await,
                Ok(Some("Bearer ghs_test_1".to_owned())),
                "{text}"
            );
        }
        // ... and where the path names none and the App has no default there is no token:
        // the header is taken out, and `acme` inside it steered nothing.
        assert_eq!(
            sent(
                &handler,
                "api.github.com",
                graphql(&in_basic("x-access-token:mondenkind-injected:acme"))
            )
            .await,
            Ok(None)
        );
        // The name beside something else is not the account either: such a header asks for
        // no one thing, and no token of the App's is had under an account called `bot`.
        let mut request = graphql("Bearer mondenkind-injected:bot");
        request.headers.append(
            "authorization",
            "Bearer mondenkind-injected".parse().unwrap(),
        );
        let refused = sent(&handler, "api.github.com", request).await.unwrap_err();
        assert!(refused.contains("does not ask for one thing"), "{refused}");
        // And what does not ask gets the App's token, which is for every request.
        assert_eq!(
            sent(
                &handler,
                "api.github.com",
                parts("GET", "/repos/nomeaning777/x/issues")
            )
            .await,
            Ok(Some("Bearer ghs_test_2".to_owned()))
        );
        let installations: Vec<u64> = seen.calls.lock().unwrap().iter().map(|c| c.0).collect();
        assert_eq!(installations, [2, 1]);
        std::fs::remove_file(key).unwrap();
        std::fs::remove_file(bot).unwrap();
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
            google: None,
            pagerduty: None,
            slack: None,
            service_accounts: None,
            connection_of: None,
            cloudsql: Arc::new(crate::cloudsql::Addresses::new()),
            body_slots: Arc::new(BodySlots::default()),
            tunnels: Arc::new(Tunnels::default()),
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

        // The placeholder inside HTTP Basic does not ask: Basic is not looked into, and such
        // a credential is the client's own, refused where the secret waits to be asked for.
        let mut request = parts("GET", "/v1/items");
        let basic =
            base64::engine::general_purpose::STANDARD.encode("x-access-token:mondenkind-injected");
        request
            .headers
            .insert("authorization", format!("Basic {basic}").parse().unwrap());
        let rejection = handler
            .inspect(peer, "api.example.org", &mut request)
            .await
            .unwrap_err();
        assert_eq!(rejection.status, StatusCode::FORBIDDEN);
        assert!(
            rejection.reason.contains("HTTP Basic is not looked into"),
            "{}",
            rejection.reason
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
        // header no injection fills is refused when it carries the placeholder too, told
        // that nothing is put there, and a second value of an injected header beside the
        // placeholder is refused as well.
        for (header, value, problem) in [
            ("authorization", "Bearer mine", "credential of its own"),
            ("x-api-key", "sk-mine", "credential of its own"),
            ("x-api-key", "mondenkind-injected sk-mine", "does not fill"),
            ("x-auth-token", "mine", "credential of its own"),
        ] {
            let mut request = parts("GET", "/v1/items");
            request.headers.insert(header, value.parse().unwrap());
            let rejection = handler
                .inspect(peer, "api.example.org", &mut request)
                .await
                .unwrap_err();
            assert_eq!(rejection.status, StatusCode::FORBIDDEN, "{header}: {value}");
            assert!(rejection.reason.contains(problem), "{}", rejection.reason);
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

    #[tokio::test]
    async fn a_supplied_secret_is_put_into_the_request_that_wanted_it() {
        let definitions = crate::definitions::DefinitionsFile::parse(&format!(
            "[users.local]\npermission_sets = [\"builtin:github\"]\n\
             [users.local.secrets.github]\nkind = \"github-token\"\nsupplied = true\n\
             [environments.dev]\nowner = \"user:local\"\naddresses = [\"{DEV_IP}/32\"]\n"
        ))
        .unwrap()
        .into_definitions()
        .unwrap();
        let policy =
            crate::state::shared_in_memory_with(definitions.policy().unwrap(), definitions);
        let handler = PolicyRequestHandler::new(policy.clone(), minter());
        let peer = SocketAddr::from((DEV_IP, 40000));
        let supplies = read(&policy).supplies().clone();
        let asking = || {
            let mut request = parts("GET", "/user");
            request.headers.insert(
                "authorization",
                "Bearer mondenkind-injected".parse().unwrap(),
            );
            request
        };

        let mut request = asking();
        let github: SecretRef = "user:local/github".parse().unwrap();
        let (outcome, ()) = tokio::join!(
            handler.inspect(peer, "api.github.com", &mut request),
            async {
                let wanted = supplies.wanted(std::time::Duration::from_secs(5)).await;
                assert_eq!(wanted, vec![github.clone()]);
                supplies.supply(
                    &github,
                    crate::secrets::Secret::new("gho_host".to_owned()),
                    Timestamp::now() + jiff::SignedDuration::from_mins(5),
                );
            }
        );
        outcome.unwrap();
        let authorization = request.headers.get("authorization").unwrap();
        assert_eq!(authorization, "Bearer gho_host");
        assert!(authorization.is_sensitive());

        // Held, for git's requests too, which do not ask by the placeholder.
        let mut request = parts("GET", "/nomeaning777/private.git/info/refs");
        handler
            .inspect(peer, "github.com", &mut request)
            .await
            .unwrap();
        let basic = base64::engine::general_purpose::STANDARD.encode("x-access-token:gho_host");
        assert_eq!(
            request.headers.get("authorization").unwrap(),
            &format!("Basic {basic}")
        );

        // Nobody has it: the request fails and says why, and the placeholder goes nowhere.
        supplies.forget();
        let mut request = asking();
        let (outcome, ()) = tokio::join!(
            handler.inspect(peer, "api.github.com", &mut request),
            async {
                supplies.wanted(std::time::Duration::from_secs(5)).await;
                supplies.fail(&github, "`gh auth token` failed on the host".to_owned());
            }
        );
        let rejection = outcome.unwrap_err();
        assert_eq!(rejection.status, StatusCode::BAD_GATEWAY);
        assert_eq!(
            rejection.reason,
            "secret user:local/github is unavailable: `gh auth token` failed on the host"
        );
    }

    /// alice's App (installed for nomeaning777/* and acme/tot, `default` as given) injected
    /// into api.github.com, which `gh` allows whole.
    fn app_policy(key: &std::path::Path, default: Option<&str>) -> SharedPolicy {
        app_policy_scoped(key, default, mondenkind_core::Scope::new(), None)
    }

    /// [`app_policy`], the set lending the App with `scope`; and with `bot`, a file, a secret
    /// beside it that answers to the name `bot` on the same header.
    fn app_policy_scoped(
        key: &std::path::Path,
        default: Option<&str>,
        scope: mondenkind_core::Scope,
        bot: Option<&std::path::Path>,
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
        if bot.is_some() {
            set.secrets.push(SecretParameter {
                name: SecretName::new("bot").unwrap(),
                scope: Default::default(),
                inject: vec![
                    Injection::from_parts(
                        "api.github.com",
                        "Authorization",
                        Some("Bearer {value}"),
                    )
                    .unwrap()
                    .on_placeholder("mondenkind-injected:bot")
                    .unwrap(),
                ],
                ssh: Vec::new(),
            });
        }
        let default = default.map_or(String::new(), |d| format!(r#","default":"{d}""#));
        let kind = SecretKind::from_parts(
            "github-app",
            &format!(
                r#"{{"app_id":42,"installations":[{{"id":1,"repositories":["nomeaning777/*"],"permissions":{{"contents":"write"}}}},{{"id":2,"repositories":["acme/tot"],"permissions":{{"contents":"read"}}}}]{default}}}"#
            ),
        )
        .unwrap();
        let mut secrets = Secrets::from([(
            SecretName::new("app").unwrap(),
            SecretSpec {
                kind,
                source: SecretSource::File(key.to_owned()),
                description: String::new(),
                readable: false,
            },
        )]);
        if let Some(bot) = bot {
            secrets.insert(
                SecretName::new("bot").unwrap(),
                SecretSpec {
                    kind: SecretKind::Opaque,
                    source: SecretSource::File(bot.to_owned()),
                    description: String::new(),
                    readable: false,
                },
            );
        }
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
            group_contacts: BTreeMap::new(),
            mcp_servers: BTreeMap::new(),
            members: BTreeMap::new(),
            additional_groups: BTreeMap::new(),
            nodes: BTreeMap::new(),
            kubernetes_namespaces: BTreeMap::new(),
            secrets: BTreeMap::from([(alice, secrets)]),
            egress: BTreeMap::new(),
            request_rules: Vec::new(),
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
            google: None,
            pagerduty: None,
            slack: None,
            service_accounts: None,
            connection_of: None,
            cloudsql: Arc::new(crate::cloudsql::Addresses::new()),
            body_slots: Arc::new(BodySlots::default()),
            tunnels: Arc::new(Tunnels::default()),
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
        // And so is a credential of the environment's own, which the App's token was to
        // replace: it does not go on to GitHub in the token's place.
        let mut request = parts("GET", "/repos/stranger/x");
        request
            .headers
            .insert("authorization", "Bearer ghp_mine".parse().unwrap());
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
            google: None,
            pagerduty: None,
            slack: None,
            service_accounts: None,
            connection_of: None,
            cloudsql: Arc::new(crate::cloudsql::Addresses::new()),
            body_slots: Arc::new(BodySlots::default()),
            tunnels: Arc::new(Tunnels::default()),
        };
        (handler, fake)
    }

    /// alice signed in to Google as `user:alice/google`, with Google's hosts pinned
    /// (`gcp_hosts = ["*.googleapis.com"]`); the sign-in is injected into Drive on
    /// www.googleapis.com on the placeholder, and into gmail.googleapis.com, Cloud SQL's
    /// Admin API, STS and IAM Credentials on every request, and into `X-Person` for Tasks on
    /// every request. Her
    /// `upload` key is injected into the same header for
    /// `POST /drive/v3/upload/**`, more narrowly than the sign-in, and for `/calendar/**` on
    /// every request.
    async fn google_handler() -> (PolicyRequestHandler, Arc<crate::google_login::tests::Fake>) {
        use mondenkind_core::{
            Attachment, DomainMatcher, Injection, IsolatedEnvironment, Permission, PermissionSet,
            PermissionSetId, SecretName, SecretParameter, UserId,
        };
        use mondenkind_store::Definitions;

        crate::secrets::test_vault();
        let (fake, base) = crate::google_login::tests::fake_google().await;
        let alice = Principal::User(UserId::new("alice").unwrap());
        let google: DomainMatcher = "*.googleapis.com".parse().unwrap();
        let mut set = PermissionSet::new(
            PermissionSetId::new("google").unwrap(),
            vec![Permission::GcpHost(google)],
        );
        let bearer = Some("Bearer {value}");
        set.secrets.push(SecretParameter {
            name: SecretName::new("google").unwrap(),
            scope: mondenkind_core::Scope::new(),
            inject: vec![
                Injection::from_parts_on(
                    "www.googleapis.com",
                    "Authorization",
                    bearer,
                    Some(&["/drive/**".to_owned()]),
                    None,
                )
                .unwrap(),
                Injection::from_parts("gmail.googleapis.com", "Authorization", bearer)
                    .map(Injection::always)
                    .unwrap(),
                Injection::from_parts(crate::cloudsql::ADMIN_HOST, "Authorization", bearer)
                    .map(Injection::always)
                    .unwrap(),
                Injection::from_parts("sts.googleapis.com", "Authorization", bearer)
                    .map(Injection::always)
                    .unwrap(),
                Injection::from_parts("iamcredentials.googleapis.com", "Authorization", bearer)
                    .map(Injection::always)
                    .unwrap(),
                Injection::from_parts_on(
                    "www.googleapis.com",
                    "X-Person",
                    bearer,
                    Some(&["/tasks/**".to_owned()]),
                    None,
                )
                .map(Injection::always)
                .unwrap(),
            ],
            ssh: Vec::new(),
        });
        set.secrets.push(SecretParameter {
            name: SecretName::new("upload").unwrap(),
            scope: mondenkind_core::Scope::new(),
            inject: vec![
                Injection::from_parts_on(
                    "www.googleapis.com",
                    "Authorization",
                    bearer,
                    Some(&["/drive/v3/upload/**".to_owned()]),
                    Some(&["POST".to_owned()]),
                )
                .unwrap(),
                Injection::from_parts_on(
                    "www.googleapis.com",
                    "Authorization",
                    bearer,
                    Some(&["/calendar/**".to_owned()]),
                    None,
                )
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
                    granted: vec![PermissionSetId::new("google").unwrap()],
                    requestable: Vec::new(),
                    selectable: Vec::new(),
                },
            )]),
            environments: vec![dev],
            ..Definitions::default()
        };
        let policy = crate::google::tests::signed_in(definitions);
        crate::google::tests::store(
            &policy,
            &"user:alice/upload".parse().unwrap(),
            mondenkind_store::SecretKind::Opaque,
            "upload-key",
        );
        let handler = PolicyRequestHandler {
            policy,
            github: Arc::new(crate::github::tests::test_minter()),
            env_log: Arc::new(EnvLog::new()),
            pinning: Arc::new(Pinning::new(None)),
            jwt: None,
            google: Some(Arc::new(crate::google::tests::test_google(base))),
            pagerduty: None,
            slack: None,
            service_accounts: None,
            connection_of: None,
            cloudsql: Arc::new(crate::cloudsql::Addresses::new()),
            body_slots: Arc::new(BodySlots::default()),
            tunnels: Arc::new(Tunnels::default()),
        };
        (handler, fake)
    }

    /// A sign-in in `Authorization` of Cloud SQL's Admin API takes the place of the header
    /// alone: a request for a certificate is looked into still, and the tokens its body
    /// would log in to a database with must be the environment's own.
    #[tokio::test]
    async fn a_certificate_asked_for_with_a_google_sign_in_is_judged_still() {
        let (handler, _fake) = google_handler().await;
        let peer = SocketAddr::from((DEV_IP, 40000));
        let dev = EnvironmentId::new("dev").unwrap();
        let now = Timestamp::now();
        handler.pinning.remember(
            &dev,
            "ya29.login",
            now + jiff::SignedDuration::from_hours(1),
            now,
        );
        for path in [
            "/sql/v1beta4/projects/proj/instances/main:generateEphemeralCert",
            "/sql/v1beta4/projects/proj/instances/main/createEphemeral",
        ] {
            let mut cert = parts("POST", path);
            let inspection = handler
                .inspect(peer, crate::cloudsql::ADMIN_HOST, &mut cert)
                .await
                .unwrap();
            // The sign-in went in...
            let authorization = cert.headers.get("authorization").unwrap();
            assert!(
                authorization.to_str().unwrap().starts_with("Bearer ya29."),
                "{path}"
            );
            // ...and the body is looked at all the same.
            assert_eq!(
                inspection.request_body,
                Some(crate::gcp::EXCHANGE_BODY_LIMIT),
                "{path}"
            );
            handler
                .inspect_body(
                    peer,
                    crate::cloudsql::ADMIN_HOST,
                    &cert,
                    &bytes::Bytes::copy_from_slice(
                        br#"{"public_key": "k", "access_token": "ya29.login"}"#,
                    ),
                )
                .await
                .unwrap();
            let refused = handler
                .inspect_body(
                    peer,
                    crate::cloudsql::ADMIN_HOST,
                    &cert,
                    &bytes::Bytes::copy_from_slice(
                        br#"{"public_key": "k", "access_token": "ya29.elsewhere"}"#,
                    ),
                )
                .await
                .unwrap_err();
            assert!(
                refused
                    .reason
                    .contains("a database login token ProxyBox did not see made"),
                "{path}: {}",
                refused.reason
            );
        }
        // Anything else there goes on with the sign-in, not looked into.
        let mut instances = parts("GET", "/sql/v1beta4/projects/proj/instances");
        let inspection = handler
            .inspect(peer, crate::cloudsql::ADMIN_HOST, &mut instances)
            .await
            .unwrap();
        assert_eq!(inspection, Inspection::none());
    }

    #[tokio::test]
    async fn a_google_sign_in_put_in_by_proxybox_is_let_past_the_pinning() {
        let (handler, fake) = google_handler().await;
        let peer = SocketAddr::from((DEV_IP, 40000));
        let authorization = |request: &http::request::Parts| {
            request
                .headers
                .get("authorization")
                .map(|v| v.to_str().unwrap().to_owned())
        };
        let request = |method: &str, path: &str, credential: Option<&str>| {
            let mut request = parts(method, path);
            if let Some(credential) = credential {
                request
                    .headers
                    .insert("authorization", credential.parse().unwrap());
            }
            request
        };
        const TOKEN: &str = "Bearer ya29.1-from-1//refresh-0";
        let placeholder = Some("Bearer mondenkind-injected");

        // Drive asks by the placeholder: the person's token goes in, writes included.
        for method in ["GET", "POST"] {
            let mut drive = request(method, "/drive/v3/files", placeholder);
            handler
                .inspect(peer, "www.googleapis.com", &mut drive)
                .await
                .unwrap();
            assert_eq!(authorization(&drive).as_deref(), Some(TOKEN), "{method}");
        }
        // A write that does not ask is held to the pinning: no credential, refused.
        let mut bare = request("POST", "/drive/v3/files", None);
        let refused = handler
            .inspect(peer, "www.googleapis.com", &mut bare)
            .await
            .unwrap_err();
        assert!(
            refused.reason.contains("written to without a credential"),
            "{}",
            refused.reason
        );
        // Cloud Storage shares the host and is not the injection's: pinned as ever. A
        // credential made from the environment's own tokens goes on as it is...
        let dev = EnvironmentId::new("dev").unwrap();
        handler.pinning.remember(
            &dev,
            "ya29.known",
            Timestamp::now() + jiff::SignedDuration::from_hours(1),
            Timestamp::now(),
        );
        let mut storage = request("POST", "/storage/v1/b/x/o", Some("Bearer ya29.known"));
        handler
            .inspect(peer, "www.googleapis.com", &mut storage)
            .await
            .unwrap();
        assert_eq!(
            authorization(&storage).as_deref(),
            Some("Bearer ya29.known")
        );
        // ...one from elsewhere does not...
        let mut foreign = request("POST", "/storage/v1/b/x/o", Some("Bearer ya29.elsewhere"));
        let refused = handler
            .inspect(peer, "www.googleapis.com", &mut foreign)
            .await
            .unwrap_err();
        assert!(
            refused
                .reason
                .contains("ProxyBox does not recognize this credential for this environment"),
            "{}",
            refused.reason
        );
        // ...nor does the placeholder, which nothing answers there...
        let mut asking = request("POST", "/storage/v1/b/x/o", placeholder);
        let refused = handler
            .inspect(peer, "www.googleapis.com", &mut asking)
            .await
            .unwrap_err();
        assert!(
            refused
                .reason
                .contains("has no credential for Authorization on this request"),
            "{}",
            refused.reason
        );
        // ...and reads without one go, with nothing put in.
        let mut read_storage = request("GET", "/storage/v1/b/x/o", None);
        handler
            .inspect(peer, "www.googleapis.com", &mut read_storage)
            .await
            .unwrap();
        assert_eq!(authorization(&read_storage), None);

        // For every request on Gmail: in it goes, and a credential the environment brought
        // is taken out for it.
        for credential in [None, Some("Bearer ya29.from-elsewhere")] {
            let mut send = request("POST", "/gmail/v1/users/me/messages/send", credential);
            handler
                .inspect(peer, "gmail.googleapis.com", &mut send)
                .await
                .unwrap();
            assert_eq!(
                authorization(&send).as_deref(),
                Some(TOKEN),
                "{credential:?}"
            );
        }

        // The MCP relay's own requests get it the same way.
        let mut relayed = request("POST", "/mcp/v1", None);
        let used = handler
            .inject(
                peer,
                &EnvironmentId::new("dev").unwrap(),
                &DomainName::parse("gmail.googleapis.com").unwrap(),
                &mut relayed,
                true,
            )
            .await
            .unwrap();
        assert_eq!(used, ["user:alice/google"]);
        assert_eq!(authorization(&relayed).as_deref(), Some(TOKEN));

        // Where another secret wins `Authorization`, the request is held to the pinning: the
        // key ProxyBox would put in is none of Google's credentials.
        let mut upload = request("POST", "/drive/v3/upload/files", placeholder);
        let refused = handler
            .inspect(peer, "www.googleapis.com", &mut upload)
            .await
            .unwrap_err();
        assert!(
            refused
                .reason
                .contains("ProxyBox does not recognize this credential for this environment"),
            "{}",
            refused.reason
        );

        // Where Google's credentials are made, the pinning holds whatever is injected: a
        // credential it knows does not let the sign-in be sent in its place.
        let mut generate = request(
            "POST",
            "/v1/projects/-/serviceAccounts/x@p.iam.gserviceaccount.com:generateAccessToken",
            Some("Bearer ya29.known"),
        );
        let refused = handler
            .inspect(peer, "iamcredentials.googleapis.com", &mut generate)
            .await
            .unwrap_err();
        assert!(
            refused
                .reason
                .contains("the request requires a GCP credential that ProxyBox recognizes for this environment"),
            "{}",
            refused.reason
        );
        let mut exchange = request("POST", "/v1/token", None);
        assert!(
            handler
                .inspect(peer, "sts.googleapis.com", &mut exchange)
                .await
                .is_err()
        );
        let mut other = request("POST", "/v1/whatever", None);
        let refused = handler
            .inspect(peer, "sts.googleapis.com", &mut other)
            .await
            .unwrap_err();
        assert!(
            refused
                .reason
                .contains("the request requires a GCP credential that ProxyBox recognizes for this environment"),
            "{}",
            refused.reason
        );
        // Elsewhere too, the pinning judges what is sent: a credential it knows, replaced by
        // another secret for every request, does not go.
        let mut calendar = request(
            "POST",
            "/calendar/v3/calendars/primary/events",
            Some("Bearer ya29.known"),
        );
        let refused = handler
            .inspect(peer, "www.googleapis.com", &mut calendar)
            .await
            .unwrap_err();
        assert!(
            refused
                .reason
                .contains("ProxyBox does not recognize this credential for this environment"),
            "{}",
            refused.reason
        );
        // One token for all of it, made once.
        assert_eq!(*fake.renewals.lock().unwrap(), 1);
    }

    /// GCP tokens issued, as in `[gcp]`: STS exchanges are let through to be watched.
    fn gcp_issuing() -> Pinning {
        let key = std::env::temp_dir()
            .join(format!("mondenkind-http-gcp-{}", uuid::Uuid::new_v4()))
            .join("issuer.p8");
        Pinning::new(Some(Arc::new(crate::gcp::Gcp::new(
            Arc::new(crate::oidc::Issuer::open(&key, "https://proxybox.example").unwrap()),
            "aud".into(),
            jiff::SignedDuration::from_mins(10),
        ))))
    }

    #[tokio::test]
    async fn an_exchange_at_sts_takes_no_credential_but_its_own() {
        use mondenkind_core::{
            Attachment, DomainMatcher, IsolatedEnvironment, Permission, PermissionSet,
            PermissionSetId, UserId,
        };
        use mondenkind_store::Definitions;

        let peer = SocketAddr::from((DEV_IP, 40000));
        let dev = EnvironmentId::new("dev").unwrap();
        let exchange = |authorization: Option<&str>| {
            let mut request = parts("POST", "/v1/token");
            if let Some(value) = authorization {
                request
                    .headers
                    .insert("authorization", value.parse().unwrap());
            }
            request
        };
        let watched = Inspection {
            request_body: Some(crate::gcp::EXCHANGE_BODY_LIMIT),
            response_body: Some(crate::gcp::EXCHANGE_BODY_LIMIT),
        };

        // Google's hosts pinned, nothing injected: an exchange without a credential is
        // watched, with one is held to the rule.
        let alice = Principal::User(UserId::new("alice").unwrap());
        let google: DomainMatcher = "*.googleapis.com".parse().unwrap();
        let set = PermissionSet::new(
            PermissionSetId::new("gcp").unwrap(),
            vec![Permission::GcpHost(google)],
        );
        let mut environment =
            IsolatedEnvironment::new(EnvironmentId::new("dev").unwrap(), alice.clone());
        environment
            .addresses
            .insert(format!("{DEV_IP}/32").parse().unwrap());
        let definitions = Definitions {
            permission_sets: vec![set],
            attachments: BTreeMap::from([(
                alice,
                Attachment {
                    granted: vec![PermissionSetId::new("gcp").unwrap()],
                    requestable: Vec::new(),
                    selectable: Vec::new(),
                },
            )]),
            environments: vec![environment],
            ..Definitions::default()
        };
        let plain = PolicyRequestHandler {
            policy: crate::state::shared_in_memory_with(definitions.policy().unwrap(), definitions),
            github: Arc::new(crate::github::tests::test_minter()),
            env_log: Arc::new(EnvLog::new()),
            pinning: Arc::new(gcp_issuing()),
            jwt: None,
            google: None,
            pagerduty: None,
            slack: None,
            service_accounts: None,
            connection_of: None,
            cloudsql: Arc::new(crate::cloudsql::Addresses::new()),
            body_slots: Arc::new(BodySlots::default()),
            tunnels: Arc::new(Tunnels::default()),
        };
        let mut bare = exchange(None);
        assert_eq!(
            plain
                .inspect(peer, "sts.googleapis.com", &mut bare)
                .await
                .unwrap(),
            watched
        );
        let mut foreign = exchange(Some("Bearer ya29.elsewhere"));
        let refused = plain
            .inspect(peer, "sts.googleapis.com", &mut foreign)
            .await
            .unwrap_err();
        assert!(
            refused
                .reason
                .contains("ProxyBox does not recognize this credential for this environment"),
            "{}",
            refused.reason
        );
        plain.pinning.remember(
            &dev,
            "ya29.known",
            Timestamp::now() + jiff::SignedDuration::from_hours(1),
            Timestamp::now(),
        );
        let mut known = exchange(Some("Bearer ya29.known"));
        assert_eq!(
            plain
                .inspect(peer, "sts.googleapis.com", &mut known)
                .await
                .unwrap(),
            watched
        );

        // A Google sign-in injected into STS on every request does not ride along with an
        // exchange.
        let (mut signed_in, _fake) = google_handler().await;
        signed_in.pinning = Arc::new(gcp_issuing());
        let mut bare = exchange(None);
        let refused = signed_in
            .inspect(peer, "sts.googleapis.com", &mut bare)
            .await
            .unwrap_err();
        assert!(
            refused
                .reason
                .contains("the request requires a GCP credential that ProxyBox recognizes for this environment"),
            "{}",
            refused.reason
        );
    }

    /// What the audit trail counts of `kind` (`secret.injected`, `token.issued`) for `host`,
    /// by what was put in.
    fn counted(policy: &SharedPolicy, kind: &str, host: &str) -> BTreeMap<String, u64> {
        let (audit, store) = {
            let policy = read(policy);
            (policy.audit().clone(), policy.store().clone())
        };
        audit.flush().unwrap();
        let key = if kind == "token.issued" { "to" } else { "host" };
        let mut counted = BTreeMap::new();
        for event in store
            .audit_since(Timestamp::now() - jiff::SignedDuration::from_hours(1), None)
            .unwrap()
            .into_iter()
            .filter(|event| event.kind == kind && event.detail[key] == host)
        {
            *counted.entry(event.subject.clone().unwrap()).or_default() += event.count;
        }
        counted
    }

    #[tokio::test]
    async fn a_request_the_pinning_refuses_gets_nothing_made_or_counted() {
        let (handler, fake) = google_handler().await;
        let peer = SocketAddr::from((DEV_IP, 40000));
        let dev = EnvironmentId::new("dev").unwrap();
        handler.pinning.remember(
            &dev,
            "ya29.known",
            Timestamp::now() + jiff::SignedDuration::from_hours(1),
            Timestamp::now(),
        );
        let request = |method: &str, path: &str, credential: Option<&str>| {
            let mut request = parts(method, path);
            if let Some(credential) = credential {
                request
                    .headers
                    .insert("authorization", credential.parse().unwrap());
            }
            request
        };
        // Each would get a credential ProxyBox puts into `Authorization`: the sign-in, which
        // is not let past the pinning there, or the `upload` key, which is not one Google
        // made for the environment. Refused before any token is made: Google is not asked
        // for one, and nothing is counted as put in.
        for (host, mut refused, reason) in [
            (
                "iamcredentials.googleapis.com",
                request(
                    "POST",
                    "/v1/projects/-/serviceAccounts/x@p.iam.gserviceaccount.com:generateAccessToken",
                    Some("Bearer ya29.known"),
                ),
                NEEDS_RECOGNIZED,
            ),
            (
                "sts.googleapis.com",
                request("POST", "/v1/token", None),
                NEEDS_RECOGNIZED,
            ),
            (
                "www.googleapis.com",
                request(
                    "POST",
                    "/calendar/v3/calendars/primary/events",
                    Some("Bearer ya29.known"),
                ),
                "ProxyBox does not recognize this credential for this environment",
            ),
        ] {
            let rejection = handler.inspect(peer, host, &mut refused).await.unwrap_err();
            assert!(
                rejection.reason.contains(reason),
                "{host}: {}",
                rejection.reason
            );
            assert_eq!(
                counted(&handler.policy, "secret.injected", host),
                BTreeMap::new(),
                "{host}"
            );
        }
        assert_eq!(*fake.renewals.lock().unwrap(), 0);
        assert!(fake.calls.lock().unwrap().is_empty());

        // What goes on is counted once it is to go.
        let mut drive = request("GET", "/drive/v3/files", Some("Bearer mondenkind-injected"));
        handler
            .inspect(peer, "www.googleapis.com", &mut drive)
            .await
            .unwrap();
        assert_eq!(*fake.renewals.lock().unwrap(), 1);
        assert_eq!(
            counted(&handler.policy, "secret.injected", "www.googleapis.com"),
            BTreeMap::from([("user:alice/google".to_owned(), 1)])
        );
    }

    #[tokio::test]
    async fn a_token_for_a_request_the_pinning_refuses_is_not_made() {
        let dir =
            std::env::temp_dir().join(format!("mondenkind-pinned-jwt-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let text = format!(
            r#"
[permission_sets.both]
gcp_hosts = ["*.googleapis.com"]
http = [{{ domain = "notes.example.org" }}]
jwt = [{{ audience = "uploads", inject = [
  {{ domain = "storage.googleapis.com", header = "Authorization", format = "Bearer {{value}}", when = "always" }},
  {{ domain = "notes.example.org", header = "Authorization", format = "Bearer {{value}}", when = "always" }},
] }}]

[users.alice]
permission_sets = ["both"]

[environments.dev]
owner = "user:alice"
addresses = ["{DEV_IP}/32"]
"#
        );
        let definitions = crate::definitions::DefinitionsFile::parse(&text)
            .unwrap()
            .into_definitions()
            .unwrap();
        let policy =
            crate::state::shared_in_memory_with(definitions.policy().unwrap(), definitions);
        let handler =
            PolicyRequestHandler::new(policy.clone(), minter()).with_jwt(token_issuer(&dir));
        let peer = SocketAddr::from((DEV_IP, 40000));
        // Pinned: the token would go into `Authorization`, so it is not made.
        let mut upload = parts("POST", "/upload/storage/v1/b/x/o");
        let rejection = handler
            .inspect(peer, "storage.googleapis.com", &mut upload)
            .await
            .unwrap_err();
        assert!(
            rejection
                .reason
                .contains("the request requires a GCP credential that ProxyBox recognizes for this environment"),
            "{}",
            rejection.reason
        );
        assert_eq!(
            counted(&policy, "token.issued", "storage.googleapis.com"),
            BTreeMap::new()
        );
        // Not pinned: made, and counted.
        let mut notes = parts("POST", "/notes");
        handler
            .inspect(peer, "notes.example.org", &mut notes)
            .await
            .unwrap();
        assert_eq!(
            counted(&policy, "token.issued", "notes.example.org"),
            BTreeMap::from([("jwt:uploads".to_owned(), 1)])
        );
    }

    #[tokio::test]
    async fn a_credential_that_lapses_while_the_request_waits_does_not_go() {
        let (handler, fake) = google_handler().await;
        let handler = Arc::new(handler);
        let peer = SocketAddr::from((DEV_IP, 40000));
        // A known credential that lapses shortly, in `Authorization`; the sign-in goes into
        // another header, and Google is slow to make its token.
        handler.pinning.remember(
            &EnvironmentId::new("dev").unwrap(),
            "ya29.brief",
            Timestamp::now() + jiff::SignedDuration::from_millis(200),
            Timestamp::now(),
        );
        let held = crate::google_login::tests::Gate::default();
        *fake.renewal_gate.lock().unwrap() = Some(held.clone());
        let waiting = {
            let handler = handler.clone();
            tokio::spawn(async move {
                let mut tasks = parts("POST", "/tasks/v1/users/@me/lists");
                tasks
                    .headers
                    .insert("authorization", "Bearer ya29.brief".parse().unwrap());
                handler
                    .inspect(peer, "www.googleapis.com", &mut tasks)
                    .await
            })
        };
        // Judged good before the token is made; it lapses meanwhile.
        held.started.notified().await;
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        held.release.notify_one();
        let rejection = waiting.await.unwrap().unwrap_err();
        assert!(
            rejection
                .reason
                .contains("this environment's GCP credential has expired"),
            "{}",
            rejection.reason
        );
    }

    #[tokio::test]
    async fn a_stored_credential_is_judged_by_its_value() {
        let dir = std::env::temp_dir().join(format!("mondenkind-stored-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let key = dir.join("gcs");
        let text = format!(
            r#"
[permission_sets.calendar]
gcp_hosts = ["*.googleapis.com"]
secrets = ["gcs"]
inject = [
  {{ secret = "gcs", domain = "www.googleapis.com", header = "Authorization", format = "Bearer {{value}}", when = "always", paths = ["/calendar/**"] }},
  {{ secret = "gcs", domain = "www.googleapis.com", header = "Authorization", format = "Token {{value}}", when = "always", paths = ["/tasks/**"] }},
  {{ secret = "gcs", domain = "iamcredentials.googleapis.com", header = "Authorization", format = "Bearer {{value}}", when = "always" }},
]

[users.alice]
permission_sets = ["calendar"]

[users.alice.secrets.gcs]
file = "{key}"

[environments.dev]
owner = "user:alice"
addresses = ["{DEV_IP}/32"]
"#,
            key = key.display(),
        );
        let definitions = crate::definitions::DefinitionsFile::parse(&text)
            .unwrap()
            .into_definitions()
            .unwrap();
        let policy =
            crate::state::shared_in_memory_with(definitions.policy().unwrap(), definitions);
        let env_log = Arc::new(EnvLog::new());
        let handler =
            PolicyRequestHandler::new(policy.clone(), minter()).with_env_log(env_log.clone());
        let peer = SocketAddr::from((DEV_IP, 40000));
        let dev = EnvironmentId::new("dev").unwrap();
        let now = Timestamp::now();
        // A token the environment's own exchange gave, kept as an opaque secret too.
        handler.pinning.learn(
            &dev,
            StatusCode::OK,
            br#"{"access_token":"ya29.learned","expires_in":3600}"#,
            now,
        );
        handler.pinning.remember(
            &dev,
            "ya29.lapsed",
            now - jiff::SignedDuration::from_secs(1),
            now,
        );
        let calendar = || parts("GET", "/calendar/v3/users/me/calendarList");

        // Put in, as it is known: it goes, once read, and is counted.
        std::fs::write(&key, "ya29.learned\n").unwrap();
        let mut request = calendar();
        handler
            .inspect(peer, "www.googleapis.com", &mut request)
            .await
            .unwrap();
        assert_eq!(
            request.headers.get("authorization").unwrap(),
            "Bearer ya29.learned"
        );
        assert_eq!(
            counted(&policy, "secret.injected", "www.googleapis.com"),
            BTreeMap::from([("user:alice/gcs".to_owned(), 1)])
        );

        // Otherwise, refused for what the pinning finds of it: never seen made, expired, or
        // of a kind it does not know.
        for (value, path, reason) in [
            (
                "ya29.never",
                "/calendar/v3/users/me/calendarList",
                "ProxyBox does not recognize this credential for this environment",
            ),
            (
                "ya29.lapsed",
                "/calendar/v3/users/me/calendarList",
                "this environment's GCP credential has expired",
            ),
            (
                "ya29.learned",
                "/tasks/v1/users/@me/lists",
                "a credential of an unknown kind",
            ),
        ] {
            std::fs::write(&key, value).unwrap();
            let mut request = parts("GET", path);
            let rejection = handler
                .inspect(peer, "www.googleapis.com", &mut request)
                .await
                .unwrap_err();
            assert!(
                rejection
                    .reason
                    .contains(&format!("is not allowed: {reason} (")),
                "{value} {path}: {}",
                rejection.reason
            );
        }
        assert_eq!(
            counted(&policy, "secret.injected", "www.googleapis.com"),
            BTreeMap::from([("user:alice/gcs".to_owned(), 1)])
        );
        // What to do is the set owner's, and a google-user is named only where one would
        // be let past the pinning.
        let advice = |host: &str| {
            env_log
                .entries(&dev, None)
                .into_iter()
                .find(|entry| entry.target.starts_with(host))
                .and_then(|entry| entry.advice)
                .unwrap()
        };
        let www = advice("www.googleapis.com");
        assert!(www.starts_with("ask the permission set owner to check the Authorization injection rule for this host"), "{www}");
        assert!(www.contains("or a google-user"), "{www}");
        std::fs::write(&key, "ya29.never").unwrap();
        let mut generate = parts(
            "POST",
            "/v1/projects/-/serviceAccounts/x@p.iam.gserviceaccount.com:generateAccessToken",
        );
        handler
            .inspect(peer, "iamcredentials.googleapis.com", &mut generate)
            .await
            .unwrap_err();
        let iam = advice("iamcredentials.googleapis.com");
        assert!(iam.starts_with("ask the permission set owner"), "{iam}");
        assert!(!iam.contains("google-user"), "{iam}");
    }

    #[tokio::test]
    async fn an_exchange_refused_for_its_body_is_not_counted() {
        let dir =
            std::env::temp_dir().join(format!("mondenkind-sts-count-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let key = dir.join("project");
        std::fs::write(&key, "my-project").unwrap();
        let text = format!(
            r#"
[permission_sets.gcp]
gcp_hosts = ["*.googleapis.com"]
secrets = ["project"]
inject = [{{ secret = "project", domain = "sts.googleapis.com", header = "X-Goog-User-Project", when = "always" }}]

[users.alice]
permission_sets = ["gcp"]

[users.alice.secrets.project]
file = "{key}"

[environments.dev]
owner = "user:alice"
addresses = ["{DEV_IP}/32"]
"#,
            key = key.display(),
        );
        let definitions = crate::definitions::DefinitionsFile::parse(&text)
            .unwrap()
            .into_definitions()
            .unwrap();
        let policy =
            crate::state::shared_in_memory_with(definitions.policy().unwrap(), definitions);
        let gcp = Arc::new(crate::gcp::Gcp::new(
            Arc::new(
                crate::oidc::Issuer::open(&dir.join("issuer.p8"), "https://proxybox.example")
                    .unwrap(),
            ),
            "aud".into(),
            jiff::SignedDuration::from_mins(10),
        ));
        let handler = PolicyRequestHandler::new(policy.clone(), minter()).with_gcp(gcp.clone());
        let peer = SocketAddr::from((DEV_IP, 40000));
        let form = |token: &str| {
            form_urlencoded::Serializer::new(String::new())
                .append_pair(
                    "grant_type",
                    "urn:ietf:params:oauth:grant-type:token-exchange",
                )
                .append_pair("subject_token", token)
                .finish()
                .into_bytes()
        };
        // The exchange of a token ProxyBox did not issue: let through for its body to be
        // judged, refused then, and not counted.
        let mut foreign = parts("POST", "/v1/token");
        let inspection = handler
            .inspect(peer, "sts.googleapis.com", &mut foreign)
            .await
            .unwrap();
        assert!(inspection.request_body.is_some());
        assert_eq!(
            foreign.headers.get("x-goog-user-project").unwrap(),
            "my-project"
        );
        assert!(
            handler
                .inspect_body(
                    peer,
                    "sts.googleapis.com",
                    &foreign,
                    &bytes::Bytes::copy_from_slice(&form("eyJ.foreign.token"))
                )
                .await
                .is_err()
        );
        assert_eq!(
            counted(&policy, "secret.injected", "sts.googleapis.com"),
            BTreeMap::new()
        );
        // Its own token's: counted once the body passes.
        let environment = read(&policy)
            .environment(&EnvironmentId::new("dev").unwrap())
            .unwrap()
            .clone();
        let own = gcp
            .token(
                &environment,
                &mondenkind_core::GcpRole::new("reader").unwrap(),
                Timestamp::now(),
            )
            .unwrap()
            .token;
        let mut exchange = parts("POST", "/v1/token");
        handler
            .inspect(peer, "sts.googleapis.com", &mut exchange)
            .await
            .unwrap();
        handler
            .inspect_body(
                peer,
                "sts.googleapis.com",
                &exchange,
                &bytes::Bytes::copy_from_slice(&form(&own)),
            )
            .await
            .unwrap();
        assert_eq!(
            counted(&policy, "secret.injected", "sts.googleapis.com"),
            BTreeMap::from([("user:alice/project".to_owned(), 1)])
        );
    }

    #[tokio::test]
    async fn builtin_google_apis_puts_the_sign_in_into_workspace_alone() {
        let text = format!(
            r#"
[permission_sets.google]
includes = ["builtin:google-apis"]

[users.alice]
permission_sets = ["google"]

[environments.dev]
owner = "user:alice"
addresses = ["{DEV_IP}/32"]
"#
        );
        let definitions = crate::definitions::DefinitionsFile::parse(&text)
            .unwrap()
            .into_definitions()
            .unwrap();
        crate::secrets::test_vault();
        let (fake, base) = crate::google_login::tests::fake_google().await;
        let handler =
            PolicyRequestHandler::new(crate::google::tests::signed_in(definitions), minter())
                .with_google(Arc::new(crate::google::tests::test_google(base)));
        let peer = SocketAddr::from((DEV_IP, 40000));
        let asking = |method: &str, path: &str| {
            let mut request = parts(method, path);
            request.headers.insert(
                "authorization",
                "Bearer mondenkind-injected".parse().unwrap(),
            );
            request
        };
        const TOKEN: &str = "Bearer ya29.1-from-1//refresh-0";
        for (host, method, path) in [
            (
                "gmail.googleapis.com",
                "POST",
                "/gmail/v1/users/me/messages/send",
            ),
            ("www.googleapis.com", "GET", "/drive/v3/files"),
            ("www.googleapis.com", "POST", "/upload/drive/v3/files"),
            (
                "www.googleapis.com",
                "GET",
                "/calendar/v3/users/me/calendarList",
            ),
            ("people.googleapis.com", "GET", "/v1/people/me"),
        ] {
            let mut request = asking(method, path);
            handler.inspect(peer, host, &mut request).await.unwrap();
            assert_eq!(
                request.headers.get("authorization").unwrap(),
                TOKEN,
                "{host}{path}"
            );
        }
        // Cloud Storage beside Drive is not Workspace's: not lent by the set.
        let mut storage = parts("GET", "/storage/v1/b/x/o");
        let refused = handler
            .inspect(peer, "www.googleapis.com", &mut storage)
            .await
            .unwrap_err();
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{}", refused.reason);
        assert_eq!(*fake.renewals.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn a_google_sign_in_that_cannot_serve_is_said() {
        let (handler, fake) = google_handler().await;
        *fake.refuse_refresh.lock().unwrap() = true;
        let peer = SocketAddr::from((DEV_IP, 40000));
        let mut send = parts("POST", "/gmail/v1/users/me/messages/send");
        let refused = handler
            .inspect(peer, "gmail.googleapis.com", &mut send)
            .await
            .unwrap_err();
        assert_eq!(refused.status, StatusCode::BAD_GATEWAY);
        assert!(
            refused.reason.contains(
                "expired or was revoked on Google; sign in again: mondenkind user google login"
            ),
            "{}",
            refused.reason
        );
    }

    /// The address of `ops`, the environment of the group `sre`, in [`pagerduty_handler`].
    const OPS_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 6);

    /// `sre`, of which alice is a member, keeps `group:sre/pagerduty`, an App of acme's that
    /// may read incidents and services and write incidents, its client secret in a file; alice
    /// has signed in through it as `user:alice/pagerduty`. `sets` says what lends them: alice's
    /// environment `dev` is at `DEV_IP`, sre's `ops` at [`OPS_IP`].
    async fn pagerduty_handler(
        sets: &str,
    ) -> (
        PolicyRequestHandler,
        Arc<crate::pagerduty::tests::Fake>,
        SharedPolicy,
    ) {
        use crate::pagerduty::tests::{CLIENT_ID, CLIENT_SECRET, REDIRECT, fake_pagerduty};
        crate::secrets::test_vault();
        let (fake, base) = fake_pagerduty().await;
        let file = std::env::temp_dir().join(format!(
            "mondenkind-pagerduty-secret-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::write(&file, format!("{CLIENT_SECRET}\n")).unwrap();
        let text = format!(
            r#"
{sets}

[groups.sre.secrets.pagerduty]
kind = "pagerduty-app"
file = "{file}"
client_id = "{CLIENT_ID}"
subdomain = "acme"
scopes = ["incidents.read", "services.read", "incidents.write"]
redirect_uri = "{REDIRECT}"

[environments.ops]
owner = "group:sre"
addresses = ["{OPS_IP}/32"]

[environments.dev]
owner = "user:alice"
addresses = ["{DEV_IP}/32"]
"#,
            file = file.display(),
        );
        let definitions = crate::definitions::DefinitionsFile::parse(&text)
            .unwrap()
            .into_definitions()
            .unwrap();
        let policy =
            crate::state::shared_in_memory_with(definitions.policy().unwrap(), definitions);
        crate::pagerduty::tests::store(
            &policy,
            &crate::pagerduty::tests::secret(),
            SecretKind::PagerdutyUser(crate::pagerduty::tests::user()),
            "pd-refresh-0",
        );
        let handler = PolicyRequestHandler::new(policy.clone(), minter())
            .with_pagerduty(Arc::new(crate::pagerduty::tests::test_pagerduty(base)));
        (handler, fake, policy)
    }

    /// A request for `path` carrying `authorization`, if any.
    fn with_authorization(path: &str, authorization: Option<&str>) -> http::request::Parts {
        let mut request = parts("GET", path);
        if let Some(authorization) = authorization {
            request
                .headers
                .insert("authorization", authorization.parse().unwrap());
        }
        request
    }

    fn authorization_of(request: &http::request::Parts) -> Option<&str> {
        request
            .headers
            .get("authorization")
            .map(|value| value.to_str().unwrap())
    }

    /// The set `pd`, held by sre, lending its App narrowed to `scopes`.
    fn pagerduty_set(scopes: &str) -> String {
        format!(
            r#"
[permission_sets.pd]
domains = ["api.pagerduty.com"]
secrets = [{{ name = "pagerduty", scope = {{ scopes = "{scopes}" }} }}]
inject = [{{ secret = "pagerduty", domain = "api.pagerduty.com", header = "Authorization", format = "Bearer {{value}}" }}]

[users.alice]

[groups.sre]
members = ["alice"]
permission_sets = ["pd"]
"#
        )
    }

    #[tokio::test]
    async fn a_pagerduty_apps_token_for_the_scope_goes_into_requests_that_ask_for_it() {
        let (handler, fake, policy) = pagerduty_handler(&pagerduty_set("incidents.read")).await;
        let peer = SocketAddr::from((OPS_IP, 40000));
        // A tool that sends PagerDuty's API key form, with the placeholder.
        let mut asking = with_authorization("/incidents", Some("Token token=mondenkind-injected"));
        handler
            .inspect(peer, "api.pagerduty.com", &mut asking)
            .await
            .unwrap();
        assert_eq!(authorization_of(&asking), Some("Bearer pd-app-1"));
        let calls = fake.calls_of("client_credentials");
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0]["scope"], "as_account-us.acme incidents.read");
        assert_eq!(calls[0]["client_id"], crate::pagerduty::tests::CLIENT_ID);
        assert_eq!(
            counted(&policy, "secret.injected", "api.pagerduty.com"),
            BTreeMap::from([("group:sre/pagerduty".to_owned(), 1)])
        );
        // Kept for the next.
        let mut again = with_authorization("/services", Some("Bearer mondenkind-injected"));
        handler
            .inspect(peer, "api.pagerduty.com", &mut again)
            .await
            .unwrap();
        assert_eq!(authorization_of(&again), Some("Bearer pd-app-1"));
        // One that does not ask gets nothing, and nothing is made for it.
        let mut plain = with_authorization("/incidents", None);
        handler
            .inspect(peer, "api.pagerduty.com", &mut plain)
            .await
            .unwrap();
        assert_eq!(authorization_of(&plain), None);
        assert_eq!(fake.calls_of("client_credentials").len(), 1);
    }

    #[test]
    fn a_scope_outside_a_pagerduty_apps_scopes_is_refused_when_the_definitions_are_applied() {
        let text = format!(
            r#"{}
[groups.sre.secrets.pagerduty]
kind = "pagerduty-app"
file = "/client-secret"
client_id = "c1"
subdomain = "acme"
scopes = ["incidents.read", "services.read", "incidents.write"]
"#,
            pagerduty_set("incidents.read,users.read")
        );
        let error = crate::definitions::DefinitionsFile::parse(&text)
            .unwrap()
            .into_definitions()
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("scope users.read is not among the App's scopes"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn a_pagerduty_token_without_a_scope_asked_for_or_the_account_fails_the_request() {
        let (handler, fake, _policy) =
            pagerduty_handler(&pagerduty_set("incidents.read,services.read")).await;
        *fake.left_out.lock().unwrap() = vec!["services.read".to_owned()];
        let mut asking = with_authorization("/incidents", Some("Bearer mondenkind-injected"));
        let refused = handler
            .inspect(
                SocketAddr::from((OPS_IP, 40000)),
                "api.pagerduty.com",
                &mut asking,
            )
            .await
            .unwrap_err();
        assert_eq!(refused.status, StatusCode::BAD_GATEWAY);
        assert!(
            refused
                .reason
                .contains("PagerDuty did not grant services.read"),
            "{}",
            refused.reason
        );
        // Every scope granted, but not the App's account: no token either.
        *fake.left_out.lock().unwrap() = vec!["as_account-us.acme".to_owned()];
        let mut asking = with_authorization("/incidents", Some("Bearer mondenkind-injected"));
        let refused = handler
            .inspect(
                SocketAddr::from((OPS_IP, 40000)),
                "api.pagerduty.com",
                &mut asking,
            )
            .await
            .unwrap_err();
        assert_eq!(refused.status, StatusCode::BAD_GATEWAY);
        assert!(
            refused
                .reason
                .contains("PagerDuty did not grant the App's account (as_account-us.acme)"),
            "{}",
            refused.reason
        );
    }

    #[tokio::test]
    async fn a_pagerduty_token_refused_401_is_made_again_at_most_once_a_minute() {
        let (handler, fake, _policy) = pagerduty_handler(&pagerduty_set("incidents.read")).await;
        let peer = SocketAddr::from((OPS_IP, 40000));
        async fn send(handler: &PolicyRequestHandler, peer: SocketAddr) -> http::request::Parts {
            let mut request = with_authorization("/incidents", Some("Bearer mondenkind-injected"));
            handler
                .inspect(peer, "api.pagerduty.com", &mut request)
                .await
                .unwrap();
            request
        }
        let first = send(&handler, peer).await;
        assert_eq!(authorization_of(&first), Some("Bearer pd-app-1"));
        // An answer that is no 401 keeps it.
        handler
            .answered(peer, "api.pagerduty.com", &first, StatusCode::FORBIDDEN)
            .await;
        assert_eq!(
            authorization_of(&send(&handler, peer).await),
            Some("Bearer pd-app-1")
        );
        // PagerDuty refuses it ("Revoke All Tokens"): the next request gets a new one.
        handler
            .answered(peer, "api.pagerduty.com", &first, StatusCode::UNAUTHORIZED)
            .await;
        let second = send(&handler, peer).await;
        assert_eq!(authorization_of(&second), Some("Bearer pd-app-2"));
        // Refused again within the minute: kept, and PagerDuty is not asked again.
        handler
            .answered(peer, "api.pagerduty.com", &second, StatusCode::UNAUTHORIZED)
            .await;
        assert_eq!(
            authorization_of(&send(&handler, peer).await),
            Some("Bearer pd-app-2")
        );
        assert_eq!(fake.calls_of("client_credentials").len(), 2);
        // A request ProxyBox put nothing into drops nothing.
        let plain = with_authorization("/incidents", None);
        handler
            .answered(peer, "api.pagerduty.com", &plain, StatusCode::UNAUTHORIZED)
            .await;
    }

    #[tokio::test]
    async fn builtin_pagerduty_puts_in_a_users_sign_in_and_a_groups_app() {
        let (handler, fake, _policy) = pagerduty_handler(
            r#"
[users.alice]
permission_sets = ["builtin:pagerduty"]

[groups.sre]
members = ["alice"]
permission_sets = ["builtin:pagerduty"]
"#,
        )
        .await;
        // alice's environment: her sign-in, on either region's host.
        let dev = SocketAddr::from((DEV_IP, 40000));
        let mut mine = with_authorization("/users/me", Some("Token token=mondenkind-injected"));
        handler
            .inspect(dev, "api.pagerduty.com", &mut mine)
            .await
            .unwrap();
        assert_eq!(
            authorization_of(&mine),
            Some("Bearer pd-user-1-from-pd-refresh-0")
        );
        let mut eu = with_authorization("/users/me", Some("Bearer mondenkind-injected"));
        handler
            .inspect(dev, "api.eu.pagerduty.com", &mut eu)
            .await
            .unwrap();
        assert_eq!(
            authorization_of(&eu),
            Some("Bearer pd-user-1-from-pd-refresh-0")
        );
        // sre's environment: the App's own token, for all its scopes.
        let ops = SocketAddr::from((OPS_IP, 40000));
        let mut theirs = with_authorization("/incidents", Some("Bearer mondenkind-injected"));
        handler
            .inspect(ops, "api.pagerduty.com", &mut theirs)
            .await
            .unwrap();
        assert_eq!(authorization_of(&theirs), Some("Bearer pd-app-2"));
        assert_eq!(
            fake.calls_of("client_credentials")[0]["scope"],
            "as_account-us.acme incidents.read incidents.write services.read"
        );
        assert_eq!(fake.calls_of("refresh_token").len(), 1);
    }

    /// A handler whose definitions are `sets`, where alice is a member of `staff`, which
    /// keeps the Slack app `group:staff/slack-login`, and has signed in through it as
    /// `user:alice/slack`, `rotating` or not; `dev` is her environment, `ops` staff's.
    async fn slack_handler(
        sets: &str,
        rotating: bool,
    ) -> (
        PolicyRequestHandler,
        Arc<crate::slack::tests::Fake>,
        SharedPolicy,
    ) {
        use crate::slack::tests::{CLIENT_ID, CLIENT_SECRET, REDIRECT, fake_slack};
        crate::secrets::test_vault();
        let (fake, base) = fake_slack().await;
        let file =
            std::env::temp_dir().join(format!("mondenkind-slack-secret-{}", uuid::Uuid::new_v4()));
        std::fs::write(&file, format!("{CLIENT_SECRET}\n")).unwrap();
        let text = format!(
            r#"
{sets}

[groups.staff.secrets.slack-login]
kind = "slack-oauth-app"
file = "{file}"
client_id = "{CLIENT_ID}"
scopes = ["search:read", "users:read", "chat:write"]
redirect_uri = "{REDIRECT}"

[environments.ops]
owner = "group:staff"
addresses = ["{OPS_IP}/32"]

[environments.dev]
owner = "user:alice"
addresses = ["{DEV_IP}/32"]
"#,
            file = file.display(),
        );
        let definitions = crate::definitions::DefinitionsFile::parse(&text)
            .unwrap()
            .into_definitions()
            .unwrap();
        let policy =
            crate::state::shared_in_memory_with(definitions.policy().unwrap(), definitions);
        let value = if rotating { "xoxe-1-0" } else { "xoxp-0" };
        crate::slack::tests::store(
            &policy,
            &crate::slack::tests::secret(),
            SecretKind::SlackUser(crate::slack::tests::user(rotating)),
            value,
        );
        let handler = PolicyRequestHandler::new(policy.clone(), minter())
            .with_slack(Arc::new(crate::slack::tests::test_slack(base)));
        (handler, fake, policy)
    }

    const SLACK_USERS: &str = r#"
[users.alice]
permission_sets = ["builtin:slack"]

[groups.staff]
members = ["alice"]
"#;

    #[tokio::test]
    async fn a_renewal_slack_refuses_says_nothing_of_the_client_secret_or_refresh_token() {
        use axum::{Router, routing::post};
        let (mut handler, _, _) = slack_handler(SLACK_USERS, true).await;
        let router = Router::new().route(
            "/api/oauth.v2.access",
            post(|body: String| async move { (axum::http::StatusCode::BAD_GATEWAY, body) }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        handler.slack = Some(Arc::new(crate::slack::tests::test_slack(format!(
            "http://{}",
            listener.local_addr().unwrap()
        ))));
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let dev = SocketAddr::from((DEV_IP, 40000));
        let mut call = with_authorization("/api/auth.test", Some("Bearer mondenkind-injected"));
        let rejection = handler
            .inspect(dev, "slack.com", &mut call)
            .await
            .unwrap_err();
        assert_eq!(rejection.status, StatusCode::BAD_GATEWAY);
        let leaked = (
            rejection
                .reason
                .contains(crate::slack::tests::CLIENT_SECRET),
            rejection.reason.contains("xoxe-1-0"),
        );
        assert_eq!(
            leaked,
            (false, false),
            "(client secret, refresh token) in 502"
        );
    }

    #[tokio::test]
    async fn another_set_opening_slack_com_gets_no_token_outside_the_web_api() {
        let sets = r#"
[users.alice]
permission_sets = ["builtin:slack", "other"]

[permission_sets.other]
domains = ["slack.com"]

[groups.staff]
members = ["alice"]
"#;
        let (handler, _, _) = slack_handler(sets, false).await;
        let dev = SocketAddr::from((DEV_IP, 40000));
        let mut outside = with_authorization("/apps", Some("Bearer mondenkind-injected"));
        let result = handler.inspect(dev, "slack.com", &mut outside).await;
        assert!(
            result.is_err() || authorization_of(&outside) != Some("Bearer xoxp-0"),
            "outside API path"
        );
    }

    #[tokio::test]
    async fn uploads_to_slack_go_without_the_token() {
        let (handler, _, _) = slack_handler(SLACK_USERS, false).await;
        let dev = SocketAddr::from((DEV_IP, 40000));
        let mut upload = with_authorization("/upload/v1/url", None);
        upload.method = http::Method::POST;
        handler
            .inspect(dev, "files.slack.com", &mut upload)
            .await
            .unwrap();
        assert!(authorization_of(&upload).is_none());
        let mut upload = with_authorization("/upload/v1/url", Some("Bearer mondenkind-injected"));
        upload.method = http::Method::POST;
        let result = handler.inspect(dev, "files.slack.com", &mut upload).await;
        assert!(
            result.is_err() || authorization_of(&upload) != Some("Bearer xoxp-0"),
            "injected on upload"
        );
    }

    #[tokio::test]
    async fn builtin_slack_puts_a_persons_user_token_into_slacks_api() {
        let (handler, fake, _policy) = slack_handler(SLACK_USERS, false).await;
        let dev = SocketAddr::from((DEV_IP, 40000));
        let mut asking =
            with_authorization("/api/search.messages", Some("Bearer mondenkind-injected"));
        handler
            .inspect(dev, "slack.com", &mut asking)
            .await
            .unwrap();
        assert_eq!(authorization_of(&asking), Some("Bearer xoxp-0"));
        // Files people shared, with the same token.
        let mut file =
            with_authorization("/files-pri/T1-F1/a.png", Some("Bearer mondenkind-injected"));
        handler
            .inspect(dev, "files.slack.com", &mut file)
            .await
            .unwrap();
        assert_eq!(authorization_of(&file), Some("Bearer xoxp-0"));
        let mut thumbnail = with_authorization(
            "/files-tmb/T1-F1-abc/a_360.png",
            Some("Bearer mondenkind-injected"),
        );
        handler
            .inspect(dev, "files.slack.com", &mut thumbnail)
            .await
            .unwrap();
        assert_eq!(authorization_of(&thumbnail), Some("Bearer xoxp-0"));
        // A token of the environment's own is refused, and nothing is asked of Slack.
        let mut own = with_authorization("/api/auth.test", Some("Bearer xoxp-mine"));
        let rejection = handler
            .inspect(dev, "slack.com", &mut own)
            .await
            .unwrap_err();
        assert_eq!(rejection.status, StatusCode::FORBIDDEN);
        // Only the Web API: the rest of slack.com is not granted.
        let mut page = with_authorization("/apps", None);
        assert!(handler.inspect(dev, "slack.com", &mut page).await.is_err());
        assert!(fake.calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_rotating_slack_sign_in_gets_a_user_token_made_from_its_refresh_token() {
        let (handler, fake, policy) = slack_handler(SLACK_USERS, true).await;
        let dev = SocketAddr::from((DEV_IP, 40000));
        for _ in 0..2 {
            let mut asking = with_authorization(
                "/api/conversations.history",
                Some("Bearer mondenkind-injected"),
            );
            handler
                .inspect(dev, "slack.com", &mut asking)
                .await
                .unwrap();
            assert_eq!(
                authorization_of(&asking),
                Some("Bearer xoxe.xoxp-1-from-xoxe-1-0")
            );
        }
        assert_eq!(fake.calls_of("refresh_token").len(), 1);
        assert_eq!(
            crate::slack::tests::stored_value(&policy, &crate::slack::tests::secret()),
            "xoxe-1-rotated-1"
        );
        // Slack refusing the refresh token says to sign in again.
        let (handler, fake, _policy) = slack_handler(SLACK_USERS, true).await;
        *fake.refuse_refresh.lock().unwrap() = Some("invalid_refresh_token".into());
        let mut asking = with_authorization("/api/auth.test", Some("Bearer mondenkind-injected"));
        let rejection = handler
            .inspect(dev, "slack.com", &mut asking)
            .await
            .unwrap_err();
        assert_eq!(rejection.status, StatusCode::BAD_GATEWAY);
        assert!(
            rejection.reason.contains(
                "sign in again: mondenkind user slack login --app group:staff/slack-login"
            ),
            "{}",
            rejection.reason
        );
    }

    #[tokio::test]
    async fn a_secret_not_held_says_to_sign_in_again_or_store_it_whatever_its_kind() {
        let (handler, fake, policy) = pagerduty_handler(
            r#"
[permission_sets.tracker]
domains = ["api.tracker.example"]
secrets = ["tracker"]
inject = [{ secret = "tracker", domain = "api.tracker.example", header = "Authorization", format = "Bearer {value}" }]

[users.alice]
permission_sets = ["builtin:pagerduty", "tracker"]

[groups.sre]
members = ["alice"]
"#,
        )
        .await;
        let dev = SocketAddr::from((DEV_IP, 40000));
        let refused = |secret: &str| {
            format!(
                "secret {secret} is unavailable: neither the definitions nor its owner hold it (it was removed, or never stored); if it was a sign-in, its owner signs in again, and otherwise stores one with `mondenkind user secret put`"
            )
        };
        // alice ends her sign-in (`mondenkind user secret rm pagerduty`); the set still
        // names it.
        let alice = crate::pagerduty::tests::alice();
        assert!(
            crate::state::write(&policy)
                .delete_owned_secret(
                    &Principal::User(alice.clone()),
                    &mondenkind_core::SecretName::new("pagerduty").unwrap(),
                    &alice,
                    Timestamp::now(),
                )
                .unwrap()
        );
        let mut request = with_authorization("/users/me", Some("Bearer mondenkind-injected"));
        let rejection = handler
            .inspect(dev, "api.pagerduty.com", &mut request)
            .await
            .unwrap_err();
        assert_eq!(rejection.status, StatusCode::BAD_GATEWAY);
        assert_eq!(rejection.reason, refused("user:alice/pagerduty"));
        assert!(fake.calls.lock().unwrap().is_empty());
        // A secret of another kind that was never stored is said the same way.
        let mut request = with_authorization("/issues", Some("Bearer mondenkind-injected"));
        let rejection = handler
            .inspect(dev, "api.tracker.example", &mut request)
            .await
            .unwrap_err();
        assert_eq!(rejection.status, StatusCode::BAD_GATEWAY);
        assert_eq!(rejection.reason, refused("user:alice/tracker"));
        // The environment's log says so of each, and who can mend it.
        let failed: Vec<_> = handler
            .env_log
            .entries(&EnvironmentId::new("dev").unwrap(), None)
            .into_iter()
            .filter(|entry| entry.outcome == crate::env_log::Outcome::Failed)
            .map(|entry| (entry.target, entry.reason, entry.advice))
            .collect();
        let advice = Some(
            "tell its owner: it was removed or never stored; if it was a sign-in, they sign in again, and otherwise store it"
                .to_owned(),
        );
        let reason = "neither the definitions nor its owner hold the secret".to_owned();
        assert_eq!(failed.len(), 2, "{failed:?}");
        for target in ["user:alice/pagerduty", "user:alice/tracker"] {
            assert!(
                failed.contains(&(target.to_owned(), reason.clone(), advice.clone())),
                "{target}: {failed:?}"
            );
        }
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
            google: None,
            pagerduty: None,
            slack: None,
            service_accounts: None,
            connection_of: None,
            cloudsql: Arc::new(crate::cloudsql::Addresses::new()),
            body_slots: Arc::new(BodySlots::default()),
            tunnels: Arc::new(Tunnels::default()),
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
            policy: app_policy_scoped(&key, Some("nomeaning777"), scope, None),
            github: Arc::new(crate::github::tests::test_minter().with_api_base(base)),
            env_log: Arc::new(EnvLog::new()),
            pinning: Arc::new(Pinning::new(None)),
            jwt: None,
            google: None,
            pagerduty: None,
            slack: None,
            service_accounts: None,
            connection_of: None,
            cloudsql: Arc::new(crate::cloudsql::Addresses::new()),
            body_slots: Arc::new(BodySlots::default()),
            tunnels: Arc::new(Tunnels::default()),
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
            google: None,
            pagerduty: None,
            slack: None,
            service_accounts: None,
            connection_of: None,
            cloudsql: Arc::new(crate::cloudsql::Addresses::new()),
            body_slots: Arc::new(BodySlots::default()),
            tunnels: Arc::new(Tunnels::default()),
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
                    Some(
                        "connect by name, not by address; only an IPv4 address that is no environment's is ever granted: a public one, or one on a private network that the definitions grant"
                            .to_owned()
                    ),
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
    async fn a_role_at_the_bastion_tunnels_to_where_it_takes_logins_and_to_nothing_else() {
        use crate::access::tests::{BASTION, BASTION_PORT, HOLDER_IP, IDLE_IP, with_bastion};

        // A handler over the policy that has a bastion, told of it or not; upstream answers
        // for the bastion's name.
        let fixture = |told: bool| async move {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let dialed = Arc::new(Mutex::new(Vec::new()));
            let dial = Redirect {
                to: listener.local_addr().unwrap(),
                fail: Vec::new(),
                hang: Vec::new(),
                seen: dialed.clone(),
            };
            let upstream = answer(vec![a(&format!("{BASTION}."), PUBLIC)]);
            let resolver = FakeResolver::new([(RecordType::A, Ok(upstream))]);
            let log = Arc::new(EnvLog::new());
            Fixture {
                handler: PolicyConnectHandler::with_dial(with_bastion(told), resolver, dial)
                    .with_env_log(log.clone()),
                listener,
                dialed,
                log,
            }
        };
        let f = fixture(true).await;

        // The environment that holds a role: a plain tunnel to the port the bastion takes
        // logins on, with nothing looked into.
        let connection = f
            .handler
            .connect(target(HOLDER_IP, BASTION, BASTION_PORT))
            .await
            .unwrap();
        assert!(
            matches!(connection, Connection::Tunnel(_)),
            "{connection:?}"
        );
        assert_eq!(
            *f.dialed.lock().unwrap(),
            vec![SocketAddr::from((PUBLIC, BASTION_PORT))]
        );
        // No other port of it: a role names the bastion, not its host.
        for port in [22, 443] {
            let rejection = f
                .handler
                .connect(target(HOLDER_IP, BASTION, port))
                .await
                .unwrap_err();
            assert_eq!(rejection.status, StatusCode::FORBIDDEN, "{port}");
            assert!(
                rejection.reason.contains("not granted"),
                "{port}: {}",
                rejection.reason
            );
        }
        // The environment that holds no role is not let through to that port, though its
        // own grant reaches the host over HTTPS.
        let rejection = f
            .handler
            .connect(target(IDLE_IP, BASTION, BASTION_PORT))
            .await
            .unwrap_err();
        assert_eq!(rejection.status, StatusCode::FORBIDDEN);
        assert_eq!(f.dialed.lock().unwrap().len(), 1);
        f.handler
            .connect(target(IDLE_IP, BASTION, 443))
            .await
            .unwrap();
        assert_eq!(f.dialed.lock().unwrap().len(), 2);
        // Each has in its log what became of its attempts.
        let refused = |port: u16, reason: &str| {
            (
                Outcome::Refused,
                format!("{BASTION}:{port}"),
                reason.to_owned(),
            )
        };
        let allowed = |port: u16| (Outcome::Allowed, format!("{BASTION}:{port}"), String::new());
        let mut holders = vec![
            allowed(BASTION_PORT),
            refused(22, "port is not granted"),
            refused(443, "not granted"),
        ];
        holders.sort();
        assert_eq!(logged(&f.log, "holder"), holders);
        let mut idles = vec![allowed(443), refused(BASTION_PORT, "port is not granted")];
        idles.sort();
        assert_eq!(logged(&f.log, "idle"), idles);

        // Where the policy was not told where the bastion is, a role opens no way there.
        let f = fixture(false).await;
        let rejection = f
            .handler
            .connect(target(HOLDER_IP, BASTION, BASTION_PORT))
            .await
            .unwrap_err();
        assert_eq!(rejection.status, StatusCode::FORBIDDEN);
        assert!(f.dialed.lock().unwrap().is_empty());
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
    async fn names_on_the_tailnet_are_reached_from_the_environments_own_node() {
        let policy = policy_with_dev_node();
        let t = on_the_tailnet(&policy, true).await;
        // The host's resolver would answer, but it is never asked for a name on the tailnet:
        // the node resolves it.
        let f = fixture_on(
            policy,
            Ok(answer(vec![a("www.example.com.", PUBLIC)])),
            vec![],
            vec![],
        )
        .await;
        let handler = f
            .handler
            .with_private(t.names.clone())
            .with_environment_nodes(t.nodes.clone());

        let connection = handler
            .connect(target(DEV_IP, "db.example.net", 5432))
            .await
            .unwrap();
        let mut stream = connection.tunnel().unwrap();
        let (mut accepted, _) = t.db.accept().await.unwrap();
        stream.write_all(b"select 1").await.unwrap();
        let mut buf = [0; 8];
        accepted.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"select 1");
        // From the node of `dev`, and from no other: not ProxyBox's, not the host's network.
        assert_eq!(
            t.tailnet.dialed(),
            [("dev".to_owned(), "db.example.net".to_owned(), 5432)]
        );
        assert!(f.dialed.lock().unwrap().is_empty());
        assert!(handler.origins.resolver.seen.lock().unwrap().is_empty());

        // A host off the tailnet goes over the host's network as ever.
        handler
            .connect(target(DEV_IP, "www.example.com", 443))
            .await
            .unwrap();
        assert_eq!(*f.dialed.lock().unwrap(), [SocketAddr::from((PUBLIC, 443))]);
        assert_eq!(t.tailnet.dialed().len(), 1);
    }

    #[tokio::test]
    async fn an_environment_without_a_node_reaches_nothing_on_the_tailnet() {
        // `dev` has no node in its definition, though the others' are up.
        let policy = policy();
        let t = on_the_tailnet(&policy, false).await;
        let f = fixture_on(
            policy,
            Ok(answer(vec![a("db.example.net.", PUBLIC)])),
            vec![],
            vec![],
        )
        .await;
        let tls = Arc::new(mondenkind_tls::Authority::ephemeral().unwrap())
            .server_config()
            .unwrap();
        let handler = f
            .handler
            .with_private(t.names.clone())
            .with_environment_nodes(t.nodes.clone())
            .with_tls(tls, minter());

        // Granted, a tunnel and a host that would be looked into alike: refused.
        for (host, port) in [("db.example.net", 5432), ("api.example.org", 443)] {
            let rejection = handler
                .connect(target(DEV_IP, host, port))
                .await
                .err()
                .unwrap();
            assert_eq!(rejection.status, StatusCode::FORBIDDEN, "{host}");
            assert!(
                rejection
                    .reason
                    .contains("lives on the tailnet, and this environment has no node there"),
                "{}",
                rejection.reason
            );
        }
        // Nothing was asked of any node, ProxyBox's included, nor of the host's network or
        // its resolver.
        assert!(t.tailnet.dialed().is_empty());
        assert!(f.dialed.lock().unwrap().is_empty());
        assert!(handler.origins.resolver.seen.lock().unwrap().is_empty());
        // The environment reads that no permission would help.
        let refused = dev_entries(&f.log, crate::env_log::Outcome::Refused);
        assert_eq!(refused.len(), 2, "{refused:?}");
        for entry in &refused {
            assert_eq!(
                entry.reason,
                "lives on the tailnet, and this environment has no node there"
            );
            assert!(
                entry
                    .advice
                    .as_deref()
                    .is_some_and(|advice| advice.starts_with("not a matter of permission")),
                "{entry:?}"
            );
        }
    }

    #[tokio::test]
    async fn an_environment_whose_node_is_not_up_goes_no_other_way() {
        // `dev` has a node in its definition, which has not joined.
        let policy = policy_with_dev_node();
        let t = on_the_tailnet(&policy, false).await;
        let f = fixture_on(
            policy,
            Ok(answer(vec![a("db.example.net.", PUBLIC)])),
            vec![],
            vec![],
        )
        .await;
        let handler = f
            .handler
            .with_private(t.names.clone())
            .with_environment_nodes(t.nodes.clone());

        let rejection = handler
            .connect(target(DEV_IP, "db.example.net", 5432))
            .await
            .err()
            .unwrap();
        assert_eq!(rejection.status, StatusCode::BAD_GATEWAY);
        assert_eq!(
            rejection.reason,
            "this environment's tailnet node is not up"
        );
        assert!(t.tailnet.dialed().is_empty());
        assert!(f.dialed.lock().unwrap().is_empty());
        let failed = dev_entries(&f.log, crate::env_log::Outcome::Failed);
        assert_eq!(failed.len(), 1, "{failed:?}");
        assert_eq!(
            failed[0].reason,
            "this environment's tailnet node is not up"
        );
        assert!(
            failed[0]
                .advice
                .as_deref()
                .is_some_and(|advice| advice.contains("try again later")),
            "{failed:?}"
        );
    }

    #[tokio::test]
    async fn names_on_the_tailnet_looked_into_go_from_the_environments_node() {
        let policy = policy_with_dev_node();
        let t = on_the_tailnet(&policy, true).await;
        let f = fixture_on(
            policy,
            Ok(answer(vec![a("api.example.org.", PUBLIC)])),
            vec![],
            vec![],
        )
        .await;
        let tls = Arc::new(mondenkind_tls::Authority::ephemeral().unwrap())
            .server_config()
            .unwrap();
        let handler = f
            .handler
            .with_private(t.names.clone())
            .with_environment_nodes(t.nodes.clone())
            .with_tls(tls, minter());

        let connection = handler
            .connect(target(DEV_IP, "api.example.org", 443))
            .await
            .unwrap();
        let Connection::Intercept { interception } = connection else {
            panic!("{connection:?}");
        };
        let dev = EnvironmentId::new("dev").unwrap();
        assert_eq!(interception.route, tailnet_route(&dev));
        assert_eq!(environment_of(&interception.route), Some(dev));
        // The proxy's own connections for its requests go from the node of `dev`.
        let mut stream = handler
            .dial(&interception.route, "api.example.org", 443)
            .await
            .unwrap();
        let (mut accepted, _) = t.api.accept().await.unwrap();
        stream.write_all(b"hi").await.unwrap();
        let mut buf = [0; 2];
        accepted.read_exact(&mut buf).await.unwrap();
        assert_eq!(
            t.tailnet.dialed(),
            [("dev".to_owned(), "api.example.org".to_owned(), 443)]
        );

        // The ordinary route reaches no name on the tailnet: not from ProxyBox's node, and
        // not resolved over the host's network either.
        let rejection = handler
            .dial(&Route::default(), "api.example.org", 443)
            .await
            .err()
            .unwrap();
        assert_eq!(rejection.status, StatusCode::FORBIDDEN);
        // Nor does the route of an environment whose node is not up.
        let rejection = handler
            .dial(
                &tailnet_route(&EnvironmentId::new("other").unwrap()),
                "api.example.org",
                443,
            )
            .await
            .err()
            .unwrap();
        assert_eq!(rejection.status, StatusCode::BAD_GATEWAY);
        assert_eq!(t.tailnet.dialed().len(), 1);
        assert!(f.dialed.lock().unwrap().is_empty());
        assert!(handler.origins.resolver.seen.lock().unwrap().is_empty());
    }

    /// The internet past the exit node `jp-exit`, up or not as `exit` says, and the egress
    /// `jp` that goes out through it, its node joined. Through it, `www.example.com` is at
    /// PUBLIC, `api.example.org` and `db.example.net` at PUBLIC_2, `private.example.com` at a
    /// private address; ports 80, 443 and 5432 of both lead to `internet`.
    struct GoingOut {
        tailnet: Arc<mondenkind_tailnet::fake::FakeTailnet>,
        egresses: Arc<Egresses>,
        internet: TcpListener,
    }

    async fn going_out(exit: Result<(), &str>) -> GoingOut {
        let tailnet = Arc::new(mondenkind_tailnet::fake::FakeTailnet::new());
        tailnet.set_exit_node("jp-exit", exit);
        tailnet.add_public_name("www.example.com", &[PUBLIC.into()]);
        tailnet.add_public_name("api.example.org", &[PUBLIC_2.into()]);
        tailnet.add_public_name("db.example.net", &[PUBLIC_2.into()]);
        tailnet.add_public_name(
            "private.example.com",
            &[PUBLIC.into(), Ipv4Addr::new(192, 168, 1, 1).into()],
        );
        let internet = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        for address in [PUBLIC, PUBLIC_2] {
            for port in [80, 443, 5432] {
                tailnet.add_internet(
                    SocketAddr::from((address, port)),
                    internet.local_addr().unwrap(),
                );
            }
        }
        let egresses = Arc::new(Egresses::new(
            tailnet.clone(),
            tailnet.clone(),
            "tag:mondenkind-egress".to_owned(),
            vec![crate::egress::tests::spec("jp", "jp-exit")],
        ));
        assert!(egresses.join_missing().await.is_empty());
        GoingOut {
            tailnet,
            egresses,
            internet,
        }
    }

    const JP_NODE: &str = "mondenkind-egress-jp";

    #[tokio::test]
    async fn an_environment_that_goes_out_through_an_egress_goes_out_no_other_way() {
        let out = going_out(Ok(())).await;
        let f = fixture_on(
            policy_going_out(Some("jp"), &["jp"]),
            Ok(answer(vec![a("www.example.com.", PUBLIC)])),
            vec![],
            vec![],
        )
        .await;
        let handler = f.handler.with_egresses(out.egresses.clone());

        // A tunnel, a plain request, and raw TCP alike.
        for (host, port) in [
            ("www.example.com", 443),
            ("www.example.com", 80),
            ("db.example.net", 5432),
        ] {
            let connection = handler.connect(target(DEV_IP, host, port)).await.unwrap();
            let mut stream = connection.tunnel().unwrap();
            let (mut accepted, _) = out.internet.accept().await.unwrap();
            stream.write_all(b"hi").await.unwrap();
            let mut buf = [0; 2];
            accepted.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hi", "{host}:{port}");
        }
        // Resolved by the egress node, and reached from it: never over the host's network,
        // nor resolved by the host's resolver.
        let node = |what: &str| (JP_NODE.to_owned(), what.to_owned());
        assert_eq!(
            out.tailnet.looked_up(),
            [
                node("www.example.com"),
                node("www.example.com"),
                node("db.example.net")
            ]
        );
        assert_eq!(
            out.tailnet.dialed(),
            [
                (JP_NODE.to_owned(), PUBLIC.to_string(), 443),
                (JP_NODE.to_owned(), PUBLIC.to_string(), 80),
                (JP_NODE.to_owned(), PUBLIC_2.to_string(), 5432),
            ]
        );
        assert!(f.dialed.lock().unwrap().is_empty());
        assert!(handler.origins.resolver.seen.lock().unwrap().is_empty());
        // Each host, and the egress, which says the environment went out through it.
        let allowed = dev_entries(&f.log, crate::env_log::Outcome::Allowed);
        assert_eq!(allowed.len(), 4, "{allowed:?}");
        let through = allowed
            .iter()
            .find(|entry| entry.target == "egress:jp")
            .unwrap();
        assert_eq!(through.count, 3);

        // A name that resolves to a private address there is refused, and not dialed.
        let rejection = handler
            .connect(target(DEV_IP, "private.example.com", 443))
            .await
            .err()
            .unwrap();
        assert_eq!(rejection.status, StatusCode::BAD_GATEWAY);
        assert_eq!(out.tailnet.dialed().len(), 3);
        let refused = dev_entries(&f.log, crate::env_log::Outcome::Refused);
        assert_eq!(refused[0].reason, "resolves to a private address");
    }

    #[tokio::test]
    async fn an_environment_without_an_egress_goes_out_directly_as_ever() {
        let out = going_out(Ok(())).await;
        let f = fixture_on(
            policy_going_out(None, &["jp"]),
            Ok(answer(vec![a("www.example.com.", PUBLIC)])),
            vec![],
            vec![],
        )
        .await;
        let handler = f.handler.with_egresses(out.egresses.clone());
        handler
            .connect(target(DEV_IP, "www.example.com", 443))
            .await
            .unwrap();
        assert_eq!(*f.dialed.lock().unwrap(), [SocketAddr::from((PUBLIC, 443))]);
        assert!(out.tailnet.dialed().is_empty());
        assert!(out.tailnet.looked_up().is_empty());
    }

    #[tokio::test]
    async fn an_egress_not_granted_is_not_gone_out_through_and_nothing_goes_directly() {
        let out = going_out(Ok(())).await;
        // `dev` is to go out through vultr-sgp, which alice may ask for but does not hold.
        let policy = policy_going_out(Some("vultr-sgp"), &["jp"]);
        let f = fixture_on(
            policy.clone(),
            Ok(answer(vec![a("www.example.com.", PUBLIC)])),
            vec![],
            vec![],
        )
        .await;
        let handler = f.handler.with_egresses(out.egresses.clone());
        let rejection = handler
            .connect(target(DEV_IP, "www.example.com", 443))
            .await
            .err()
            .unwrap();
        assert_eq!(rejection.status, StatusCode::FORBIDDEN);
        assert!(
            rejection
                .reason
                .starts_with("egress vultr-sgp is not granted to this environment"),
            "{}",
            rejection.reason
        );
        assert!(f.dialed.lock().unwrap().is_empty());
        assert!(out.tailnet.dialed().is_empty());
        assert!(out.tailnet.looked_up().is_empty());
        // The log says which egress, for which host, and which set to ask for.
        let refused = dev_entries(&f.log, crate::env_log::Outcome::Refused);
        assert_eq!(refused.len(), 1, "{refused:?}");
        let vultr = EgressName::new("vultr-sgp").unwrap();
        assert_eq!(refused[0].subject, Subject::Egress(vultr));
        assert_eq!(refused[0].target, "egress:vultr-sgp");
        assert_eq!(refused[0].reason, "not granted");
        assert_eq!(refused[0].example.as_deref(), Some("www.example.com:443"));
        let state = read(&policy);
        let dev = state
            .environment(&EnvironmentId::new("dev").unwrap())
            .unwrap();
        assert_eq!(
            crate::env_log::judge(&state, dev, &refused[0], Timestamp::now()),
            crate::env_log::Now::Requestable(vec![
                mondenkind_core::PermissionSetId::new("egress-vultr-sgp").unwrap()
            ])
        );
    }

    #[tokio::test]
    async fn an_egress_that_is_not_up_fails_the_connection_rather_than_go_directly() {
        let f = |out: &GoingOut| {
            let out_egresses = out.egresses.clone();
            async move {
                let f = fixture_on(
                    policy_going_out(Some("jp"), &["jp"]),
                    Ok(answer(vec![a("www.example.com.", PUBLIC)])),
                    vec![],
                    vec![],
                )
                .await;
                let handler = f.handler.with_egresses(out_egresses);
                (handler, f.dialed, f.log)
            }
        };

        // The exit node offline.
        let out = going_out(Err("jp-exit is offline")).await;
        let (handler, dialed, log) = f(&out).await;
        let rejection = handler
            .connect(target(DEV_IP, "www.example.com", 443))
            .await
            .err()
            .unwrap();
        assert_eq!(rejection.status, StatusCode::BAD_GATEWAY);
        assert_eq!(
            rejection.reason,
            "egress jp is not up; the connection does not go out another way"
        );
        assert!(dialed.lock().unwrap().is_empty());
        assert!(out.tailnet.dialed().is_empty());
        let failed = dev_entries(&log, crate::env_log::Outcome::Failed);
        assert_eq!(failed.len(), 1, "{failed:?}");
        assert_eq!(failed[0].target, "egress:jp");
        assert_eq!(failed[0].reason, "egress jp is not up: jp-exit is offline");
        assert_eq!(failed[0].example.as_deref(), Some("www.example.com:443"));
        assert!(
            failed[0]
                .advice
                .as_deref()
                .is_some_and(|advice| advice.starts_with("not a matter of permission")),
            "{failed:?}"
        );

        // Its node not on the tailnet.
        let out = going_out(Ok(())).await;
        out.egresses.shutdown().await;
        let (handler, dialed, log) = f(&out).await;
        let rejection = handler
            .connect(target(DEV_IP, "www.example.com", 443))
            .await
            .err()
            .unwrap();
        assert_eq!(rejection.status, StatusCode::BAD_GATEWAY);
        let failed = dev_entries(&log, crate::env_log::Outcome::Failed);
        assert_eq!(
            failed[0].reason,
            "egress jp is not up: its node is not on the tailnet"
        );
        assert!(dialed.lock().unwrap().is_empty());

        // An egress the configuration does not declare, and no egresses at all.
        let f = fixture_on(
            policy_going_out(Some("jp"), &["jp"]),
            Ok(answer(vec![a("www.example.com.", PUBLIC)])),
            vec![],
            vec![],
        )
        .await;
        let rejection = f
            .handler
            .connect(target(DEV_IP, "www.example.com", 443))
            .await
            .err()
            .unwrap();
        assert_eq!(rejection.status, StatusCode::BAD_GATEWAY);
        assert_eq!(
            rejection.reason,
            "egress jp is not configured on this ProxyBox; the connection does not go out another way"
        );
        assert!(f.dialed.lock().unwrap().is_empty());
        let failed = dev_entries(&f.log, crate::env_log::Outcome::Failed);
        assert_eq!(
            failed[0].reason,
            "egress jp is not configured on this ProxyBox"
        );
    }

    #[tokio::test]
    async fn a_connection_that_chooses_an_egress_goes_out_through_it_if_granted() {
        let out = going_out(Ok(())).await;
        // `dev` names vultr-sgp, which it does not hold; it holds jp.
        let f = fixture_on(
            policy_going_out(Some("vultr-sgp"), &["jp"]),
            Ok(answer(vec![a("www.example.com.", PUBLIC)])),
            vec![],
            vec![],
        )
        .await;
        let handler = f.handler.with_egresses(out.egresses.clone());
        let choosing = |egress: &str| Target {
            egress: Some(egress.to_owned()),
            ..target(DEV_IP, "www.example.com", 443)
        };
        // The choice comes before the environment's own.
        handler.connect(choosing("jp")).await.unwrap();
        assert_eq!(
            out.tailnet.dialed(),
            [(JP_NODE.to_owned(), PUBLIC.to_string(), 443)]
        );
        // An egress the sets do not give is refused, chosen or not.
        let rejection = handler.connect(choosing("vultr-sgp")).await.err().unwrap();
        assert_eq!(rejection.status, StatusCode::FORBIDDEN);
        // What is no egress's name is a bad request.
        let rejection = handler.connect(choosing("JP")).await.err().unwrap();
        assert_eq!(rejection.status, StatusCode::BAD_REQUEST);
        assert_eq!(out.tailnet.dialed().len(), 1);
        assert!(f.dialed.lock().unwrap().is_empty());

        // An environment that names none goes out directly unless it chooses.
        let f = fixture_on(
            policy_going_out(None, &["jp"]),
            Ok(answer(vec![a("www.example.com.", PUBLIC)])),
            vec![],
            vec![],
        )
        .await;
        let handler = f.handler.with_egresses(out.egresses.clone());
        handler.connect(choosing("jp")).await.unwrap();
        assert_eq!(out.tailnet.dialed().len(), 2);
        handler
            .connect(target(DEV_IP, "www.example.com", 443))
            .await
            .unwrap();
        assert_eq!(*f.dialed.lock().unwrap(), [SocketAddr::from((PUBLIC, 443))]);
    }

    #[tokio::test]
    async fn hosts_looked_into_go_out_through_the_egress_from_a_pool_of_its_own() {
        let out = going_out(Ok(())).await;
        let f = fixture_on(
            policy_going_out(Some("jp"), &["jp"]),
            Ok(answer(vec![a("api.example.org.", PUBLIC_2)])),
            vec![],
            vec![],
        )
        .await;
        let tls = Arc::new(mondenkind_tls::Authority::ephemeral().unwrap())
            .server_config()
            .unwrap();
        let handler = f
            .handler
            .with_egresses(out.egresses.clone())
            .with_tls(tls, minter());
        let connection = handler
            .connect(target(DEV_IP, "api.example.org", 443))
            .await
            .unwrap();
        let Connection::Intercept { interception } = connection else {
            panic!("{connection:?}");
        };
        let jp = EgressName::new("jp").unwrap();
        assert_eq!(interception.route, egress_route(&jp));
        assert_eq!(egress_of(&interception.route), Some(jp));
        assert_eq!(environment_of(&interception.route), None);
        // The proxy's own connections for its requests go out through the egress.
        let mut stream = handler
            .dial(&interception.route, "api.example.org", 443)
            .await
            .unwrap();
        let (mut accepted, _) = out.internet.accept().await.unwrap();
        stream.write_all(b"hi").await.unwrap();
        let mut buf = [0; 2];
        accepted.read_exact(&mut buf).await.unwrap();
        assert_eq!(
            out.tailnet.dialed(),
            [(JP_NODE.to_owned(), PUBLIC_2.to_string(), 443)]
        );
        assert!(f.dialed.lock().unwrap().is_empty());
        // The route of an egress that is not declared goes nowhere.
        let rejection = handler
            .dial(
                &egress_route(&EgressName::new("other").unwrap()),
                "api.example.org",
                443,
            )
            .await
            .err()
            .unwrap();
        assert_eq!(rejection.status, StatusCode::BAD_GATEWAY);
        assert!(f.dialed.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn each_request_looked_into_goes_out_only_while_the_egress_is_held_and_up() {
        use mondenkind_core::{PermissionRequest, PermissionSetId, RequestId, RequestedItem};
        use mondenkind_store::audit::Via;

        let out = going_out(Ok(())).await;
        out.egresses.look().await;
        // `dev` goes out through jp, which alice may ask for, and is given for a while.
        let policy = policy_going_out(Some("jp"), &[]);
        let alice = mondenkind_core::UserId::new("alice").unwrap();
        let request = RequestId::new("r1").unwrap();
        {
            let mut state = crate::state::write(&policy);
            state
                .submit_request(
                    PermissionRequest::new(
                        request.clone(),
                        EnvironmentId::new("dev").unwrap(),
                        vec![RequestedItem::Set(
                            PermissionSetId::new("egress-jp").unwrap(),
                        )],
                        "out through Japan",
                        None,
                        Timestamp::now(),
                    )
                    .unwrap(),
                )
                .unwrap();
            state
                .approve_request(&request, &alice, Timestamp::now(), None, Via::AdminApi)
                .unwrap();
        }
        let f = fixture_on(
            policy.clone(),
            Ok(answer(vec![a("api.example.org.", PUBLIC_2)])),
            vec![],
            vec![],
        )
        .await;
        let tls = Arc::new(mondenkind_tls::Authority::ephemeral().unwrap())
            .server_config()
            .unwrap();
        let handler = f
            .handler
            .with_egresses(out.egresses.clone())
            .with_tls(tls, minter());
        let Connection::Intercept { interception } = handler
            .connect(target(DEV_IP, "api.example.org", 443))
            .await
            .unwrap()
        else {
            panic!("not looked into");
        };
        let peer = SocketAddr::from((DEV_IP, 40000));
        let ask = |interception: Interception| async move {
            let mut request = parts("GET", "/v1/items");
            interception
                .requests
                .inspect(peer, "api.example.org", &mut request)
                .await
        };
        ask(interception.clone()).await.unwrap();

        // The approval revoked: the next request on the same connection is refused, and the
        // log names the egress.
        crate::state::write(&policy)
            .revoke_request(&request, &alice, Timestamp::now(), Via::AdminApi)
            .unwrap();
        let rejection = ask(interception.clone()).await.unwrap_err();
        assert_eq!(rejection.status, StatusCode::FORBIDDEN);
        assert!(
            rejection
                .reason
                .starts_with("egress jp is not granted to this environment any more"),
            "{}",
            rejection.reason
        );
        let refused = dev_entries(&f.log, crate::env_log::Outcome::Refused);
        assert_eq!(refused[0].target, "egress:jp");
        assert_eq!(refused[0].example.as_deref(), Some("api.example.org"));

        // Held again, and then the exit node gone offline: refused while it is down, rather
        // than sent from the pool of an egress that does not go out.
        {
            let mut state = crate::state::write(&policy);
            let again = RequestId::new("r2").unwrap();
            state
                .submit_request(
                    PermissionRequest::new(
                        again.clone(),
                        EnvironmentId::new("dev").unwrap(),
                        vec![RequestedItem::Set(
                            PermissionSetId::new("egress-jp").unwrap(),
                        )],
                        "again",
                        None,
                        Timestamp::now(),
                    )
                    .unwrap(),
                )
                .unwrap();
            state
                .approve_request(&again, &alice, Timestamp::now(), None, Via::AdminApi)
                .unwrap();
        }
        ask(interception.clone()).await.unwrap();
        out.tailnet
            .set_exit_node("jp-exit", Err("jp-exit is offline"));
        out.egresses.look().await;
        let rejection = ask(interception.clone()).await.unwrap_err();
        assert_eq!(rejection.status, StatusCode::BAD_GATEWAY);
        let failed = dev_entries(&f.log, crate::env_log::Outcome::Failed);
        assert_eq!(failed[0].reason, "egress jp is not up: jp-exit is offline");
        // Back up, the same connection goes on.
        out.tailnet.set_exit_node("jp-exit", Ok(()));
        out.egresses.look().await;
        ask(interception).await.unwrap();
        assert!(f.dialed.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_request_from_an_address_that_passed_to_another_environment_is_refused() {
        use mondenkind_store::audit::Via;

        let out = going_out(Ok(())).await;
        out.egresses.look().await;
        let policy = policy_going_out(Some("jp"), &["jp"]);
        let f = fixture_on(
            policy.clone(),
            Ok(answer(vec![a("api.example.org.", PUBLIC_2)])),
            vec![],
            vec![],
        )
        .await;
        let tls = Arc::new(mondenkind_tls::Authority::ephemeral().unwrap())
            .server_config()
            .unwrap();
        let handler = f
            .handler
            .with_egresses(out.egresses.clone())
            .with_tls(tls, minter());
        let Connection::Intercept { interception } = handler
            .connect(target(DEV_IP, "api.example.org", 443))
            .await
            .unwrap()
        else {
            panic!("not looked into");
        };
        let peer = SocketAddr::from((DEV_IP, 40000));
        let ask = |interception: Interception| async move {
            let mut request = parts("GET", "/v1/items");
            interception
                .requests
                .inspect(peer, "api.example.org", &mut request)
                .await
        };
        ask(interception.clone()).await.unwrap();

        // `dev` moves to another address and `dev2` takes its own; both hold the egress and
        // the host. The connection was made for `dev`: its next request is refused.
        let definitions = crate::definitions::DefinitionsFile::parse(
            r#"
            [permission_sets.api]
            http = [{ domain = "api.example.org", methods = ["GET"], paths = ["/v1/**"] }]
            [permission_sets.egress-jp]
            egress = ["jp"]
            [users.alice]
            permission_sets = ["api", "egress-jp"]
            [environments.dev]
            owner = "user:alice"
            addresses = ["10.0.0.9/32"]
            egress = "jp"
            [environments.dev2]
            owner = "user:alice"
            addresses = ["10.0.0.5/32"]
            egress = "jp"
            "#,
        )
        .unwrap()
        .into_definitions()
        .unwrap();
        crate::state::write(&policy)
            .replace_definitions(definitions, Via::AdminApi, None)
            .unwrap();
        let rejection = ask(interception).await.unwrap_err();
        assert_eq!(rejection.status, StatusCode::FORBIDDEN);
        assert_eq!(
            rejection.reason,
            "this connection was made for another environment; connect again"
        );
        // The connection's own request handler, as the one that decides the host and chooses
        // the credentials, refuses it by itself too, in the same look at the policy.
        let bound = PolicyRequestHandler::new(policy.clone(), minter())
            .for_connection_of(EnvironmentId::new("dev").unwrap());
        let mut request = parts("GET", "/v1/items");
        let rejection = bound
            .inspect(peer, "api.example.org", &mut request)
            .await
            .unwrap_err();
        assert_eq!(rejection.status, StatusCode::FORBIDDEN);
        assert_eq!(
            rejection.reason,
            "this connection was made for another environment; connect again"
        );
        let mut request = parts("GET", "/v1/items");
        PolicyRequestHandler::new(policy.clone(), minter())
            .for_connection_of(EnvironmentId::new("dev2").unwrap())
            .inspect(peer, "api.example.org", &mut request)
            .await
            .unwrap();

        // A new connection from the address is `dev2`'s, and goes through.
        let Connection::Intercept { interception } = handler
            .connect(target(DEV_IP, "api.example.org", 443))
            .await
            .unwrap()
        else {
            panic!("not looked into");
        };
        ask(interception).await.unwrap();
    }

    #[tokio::test]
    async fn names_on_the_tailnet_go_from_the_environments_node_whatever_its_egress() {
        // `dev` has a node, and goes out through jp: names on the tailnet are not the
        // internet, and go from its node as ever.
        let policy = crate::access::tests::policy_going_out_with_node(Some("jp"), &["jp"], true);
        let t = on_the_tailnet(&policy, true).await;
        let out = going_out(Ok(())).await;
        let f = fixture_on(policy, Ok(answer(vec![])), vec![], vec![]).await;
        let handler = f
            .handler
            .with_private(t.names.clone())
            .with_environment_nodes(t.nodes.clone())
            .with_egresses(out.egresses.clone());
        handler
            .connect(target(DEV_IP, "db.example.net", 5432))
            .await
            .unwrap();
        assert_eq!(
            t.tailnet.dialed(),
            [("dev".to_owned(), "db.example.net".to_owned(), 5432)]
        );
        assert!(out.tailnet.dialed().is_empty());
        assert!(out.tailnet.looked_up().is_empty());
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
            let rejection = f
                .handler
                .dial(&Route::default(), host, 443)
                .await
                .err()
                .unwrap();
            assert_eq!(rejection.status, StatusCode::FORBIDDEN, "{host}");
        }
        assert!(f.dialed.lock().unwrap().is_empty());
        assert!(f.handler.origins.resolver.seen.lock().unwrap().is_empty());
    }

    /// A Cloud SQL connector, end to end at ProxyBox: the settings it asks the Admin API for
    /// teach ProxyBox the instance's addresses; a certificate's login token is held to the
    /// pinning; the environment granted the instance connects to the server side proxy's
    /// port of an address learnt, and nothing else does.
    #[tokio::test]
    async fn a_cloud_sql_instance_is_reached_at_the_addresses_the_admin_api_gave() {
        use crate::env_log::Outcome;
        use mondenkind_core::{
            Attachment, DomainMatcher, IsolatedEnvironment, Permission, PermissionSet,
            PermissionSetId, UserId,
        };
        use mondenkind_store::Definitions;

        const OTHER_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 9);
        let main: mondenkind_core::CloudSqlInstance = "proj:asia-northeast1:main".parse().unwrap();
        // alice's dev holds the instance, with Google's hosts pinned; bob's other holds the
        // pinned hosts alone.
        let google: DomainMatcher = "*.googleapis.com".parse().unwrap();
        let sets = vec![
            PermissionSet::new(
                PermissionSetId::new("db").unwrap(),
                vec![
                    Permission::GcpHost(google.clone()),
                    Permission::CloudSql(main.clone()),
                ],
            ),
            PermissionSet::new(
                PermissionSetId::new("gcp").unwrap(),
                vec![Permission::GcpHost(google)],
            ),
        ];
        let attach = |set: &str| Attachment {
            granted: vec![PermissionSetId::new(set).unwrap()],
            requestable: Vec::new(),
            selectable: Vec::new(),
        };
        let alice = Principal::User(UserId::new("alice").unwrap());
        let bob = Principal::User(UserId::new("bob").unwrap());
        let environment = |name: &str, owner: &Principal, address: Ipv4Addr| {
            let mut environment =
                IsolatedEnvironment::new(EnvironmentId::new(name).unwrap(), owner.clone());
            environment
                .addresses
                .insert(format!("{address}/32").parse().unwrap());
            environment
        };
        let definitions = Definitions {
            permission_sets: sets,
            attachments: BTreeMap::from([
                (alice.clone(), attach("db")),
                (bob.clone(), attach("gcp")),
            ]),
            environments: vec![
                environment("dev", &alice, DEV_IP),
                environment("other", &bob, OTHER_IP),
            ],
            ..Definitions::default()
        };
        let policy =
            crate::state::shared_in_memory_with(definitions.policy().unwrap(), definitions);
        let addresses = Arc::new(crate::cloudsql::Addresses::new());
        let requests =
            PolicyRequestHandler::new(policy.clone(), minter()).with_cloudsql(addresses.clone());
        let requests = PolicyRequestHandler {
            pinning: Arc::new(gcp_issuing()),
            ..requests
        };
        let dev = EnvironmentId::new("dev").unwrap();
        let peer = SocketAddr::from((DEV_IP, 40000));
        let now = Timestamp::now();
        for token in ["ya29.known", "ya29.login"] {
            requests
                .pinning
                .remember(&dev, token, now + jiff::SignedDuration::from_hours(1), now);
        }
        let call = |method: &str, path: &str| {
            let mut request = parts(method, path);
            request
                .headers
                .insert("authorization", "Bearer ya29.known".parse().unwrap());
            request
        };

        // The settings: the answer is watched, and teaches the addresses once it surely is
        // Google's, over TLS.
        let settings_path = "/sql/v1beta4/projects/proj/instances/main/connectSettings";
        let mut settings = call("GET", settings_path);
        let inspection = requests
            .inspect(peer, crate::cloudsql::ADMIN_HOST, &mut settings)
            .await
            .unwrap();
        assert_eq!(
            inspection,
            Inspection {
                request_body: None,
                response_body: Some(crate::gcp::EXCHANGE_BODY_LIMIT),
            }
        );
        let answer = br#"{"region": "asia-northeast1", "ipAddresses": [{"type": "PRIMARY", "ipAddress": "34.84.1.2"}, {"type": "OUTGOING", "ipAddress": "34.84.9.9"}]}"#;
        // Over plain HTTP, the answer could be anybody's: nothing is learnt, and the
        // environment hears why.
        requests
            .response(
                peer,
                crate::cloudsql::ADMIN_HOST,
                &settings,
                StatusCode::OK,
                answer,
            )
            .await;
        assert!(
            addresses
                .instances_at("34.84.1.2".parse().unwrap(), Timestamp::now())
                .is_empty()
        );
        assert!(
            logged(&requests.env_log, "dev")
                .iter()
                .any(|(_, _, reason)| reason.contains("over plain HTTP")),
            "{:?}",
            logged(&requests.env_log, "dev")
        );
        settings.extensions.insert(mondenkind_http::OverTls);
        requests
            .response(
                peer,
                crate::cloudsql::ADMIN_HOST,
                &settings,
                StatusCode::OK,
                answer,
            )
            .await;
        assert_eq!(
            addresses.instances_at("34.84.1.2".parse().unwrap(), Timestamp::now()),
            [(main.clone(), crate::cloudsql::Kind::Primary)]
        );
        assert!(
            addresses
                .instances_at("34.84.9.9".parse().unwrap(), Timestamp::now())
                .is_empty()
        );

        // A certificate: its body is looked at, and a login token from elsewhere refused.
        let cert_path = "/sql/v1beta4/projects/proj/instances/main:generateEphemeralCert";
        let mut cert = call("POST", cert_path);
        let inspection = requests
            .inspect(peer, crate::cloudsql::ADMIN_HOST, &mut cert)
            .await
            .unwrap();
        assert_eq!(
            inspection.request_body,
            Some(crate::gcp::EXCHANGE_BODY_LIMIT)
        );
        for body in [
            &br#"{"public_key": "k"}"#[..],
            br#"{"public_key": "k", "access_token": "ya29.login"}"#,
        ] {
            requests
                .inspect_body(
                    peer,
                    crate::cloudsql::ADMIN_HOST,
                    &cert,
                    &bytes::Bytes::copy_from_slice(body),
                )
                .await
                .unwrap();
        }
        let refused = requests
            .inspect_body(
                peer,
                crate::cloudsql::ADMIN_HOST,
                &cert,
                &bytes::Bytes::copy_from_slice(
                    br#"{"public_key": "k", "access_token": "ya29.elsewhere"}"#,
                ),
            )
            .await
            .unwrap_err();
        assert!(
            refused
                .reason
                .contains("a database login token ProxyBox did not see made"),
            "{}",
            refused.reason
        );
        // Each token is judged, whichever Google takes, and a path written otherwise, to
        // another of Google's hosts, is a request for a certificate all the same.
        let mut escaped = call(
            "POST",
            "/sql/v1beta4/projects/proj/instances/main%3AgenerateEphemeralCert",
        );
        let inspection = requests
            .inspect(peer, "www.googleapis.com", &mut escaped)
            .await
            .unwrap();
        assert_eq!(
            inspection.request_body,
            Some(crate::gcp::EXCHANGE_BODY_LIMIT)
        );
        // sslCerts.createEphemeral makes the same certificate, and is judged the same.
        let mut ephemeral = call(
            "POST",
            "/sql/v1beta4/projects/proj/instances/main/createEphemeral",
        );
        let inspection = requests
            .inspect(peer, crate::cloudsql::ADMIN_HOST, &mut ephemeral)
            .await
            .unwrap();
        assert_eq!(
            inspection.request_body,
            Some(crate::gcp::EXCHANGE_BODY_LIMIT)
        );
        requests
            .inspect_body(
                peer,
                crate::cloudsql::ADMIN_HOST,
                &ephemeral,
                &bytes::Bytes::copy_from_slice(
                    br#"{"public_key": "k", "access_token": "ya29.login"}"#,
                ),
            )
            .await
            .unwrap();
        for (request, body) in [
            (
                &cert,
                &br#"{"access_token": "ya29.login", "accessToken": "ya29.elsewhere"}"#[..],
            ),
            (&ephemeral, br#"{"access_token": "ya29.elsewhere"}"#),
            (
                &cert,
                br#"{"access_token": "ya29.elsewhere", "access_token": "ya29.login"}"#,
            ),
            (&escaped, br#"{"access_token": "ya29.elsewhere"}"#),
        ] {
            let refused = requests
                .inspect_body(
                    peer,
                    crate::cloudsql::ADMIN_HOST,
                    request,
                    &bytes::Bytes::copy_from_slice(body),
                )
                .await
                .unwrap_err();
            assert_eq!(refused.status, StatusCode::FORBIDDEN);
        }
        // Without a credential, no certificate is asked for, whatever the method says.
        let mut bare = parts("GET", cert_path);
        let refused = requests
            .inspect(peer, crate::cloudsql::ADMIN_HOST, &mut bare)
            .await
            .unwrap_err();
        assert!(
            refused.reason.contains("without a known credential"),
            "{}",
            refused.reason
        );

        // The connections: the granted environment reaches the server side proxy's port
        // of the address learnt, at that address.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let dialed = Arc::new(Mutex::new(Vec::new()));
        let dial = Redirect {
            to: listener.local_addr().unwrap(),
            fail: Vec::new(),
            hang: Vec::new(),
            seen: dialed.clone(),
        };
        let log = Arc::new(EnvLog::new());
        let handler = PolicyConnectHandler::with_dial(policy, FakeResolver::new([]), dial)
            .with_env_log(log.clone())
            .with_cloudsql(addresses);
        let connection = handler
            .connect(target(DEV_IP, "34.84.1.2", 3307))
            .await
            .unwrap();
        assert!(
            matches!(connection, Connection::Tunnel(_)),
            "{connection:?}"
        );
        assert_eq!(
            *dialed.lock().unwrap(),
            [SocketAddr::from(([34, 84, 1, 2], 3307))]
        );
        // Another port of it, another environment, an address nobody learnt: refused, and
        // nothing dialled.
        for (peer, host, port, why) in [
            (DEV_IP, "34.84.1.2", 5432, "is not reached"),
            (OTHER_IP, "34.84.1.2", 3307, "is not granted"),
            (DEV_IP, "34.84.1.99", 3307, "Admin API"),
        ] {
            let rejection = handler.connect(target(peer, host, port)).await.unwrap_err();
            assert_eq!(rejection.status, StatusCode::FORBIDDEN, "{host}:{port}");
            assert!(
                rejection.reason.contains(why),
                "{host}:{port}: {}",
                rejection.reason
            );
        }
        assert_eq!(dialed.lock().unwrap().len(), 1);
        let instance = "cloudsql:proj:asia-northeast1:main".to_owned();
        assert_eq!(
            logged(&log, "dev"),
            [
                (
                    Outcome::Refused,
                    "34.84.1.99:3307".to_owned(),
                    "connected by address".to_owned()
                ),
                (
                    Outcome::Refused,
                    instance.clone(),
                    "port is not the server side proxy's".to_owned()
                ),
                (Outcome::Allowed, instance.clone(), String::new()),
            ]
        );
        assert_eq!(
            logged(&log, "other"),
            [(Outcome::Refused, instance, "not granted".to_owned())]
        );
    }

    /// Where a server on a private network is, which the definitions grant by its address.
    const ON_A_PRIVATE_NETWORK: Ipv4Addr = Ipv4Addr::new(192, 168, 10, 5);

    /// `dev`, alice's, which holds raw TCP to [`PUBLIC`] on 1337, 8080 and 80, to
    /// [`ON_A_PRIVATE_NETWORK`] on 1337, and to every name there is on any port; and,
    /// however they got there, to addresses that are neither public nor on a private
    /// network. It goes out through the egress `jp`, which alice holds, when `egress` says
    /// so.
    fn by_address(egress: bool) -> SharedPolicy {
        use mondenkind_core::{Permission, TcpAccess};

        let mut definitions = crate::definitions::DefinitionsFile::parse(&format!(
            r#"
[permission_sets.ctf]
tcp = [
  {{ domain = "{PUBLIC}", ports = [1337, 8080, 80] }},
  {{ domain = "{ON_A_PRIVATE_NETWORK}", ports = [1337] }},
  {{ domain = "regex:.*", ports = ["1-65535"] }},
]
egress = ["jp"]

[users.alice]
permission_sets = ["ctf"]

[environments.dev]
owner = "user:alice"
addresses = ["{DEV_IP}/32"]
{}
"#,
            if egress { "egress = \"jp\"" } else { "" }
        ))
        .unwrap()
        .into_definitions()
        .unwrap();
        for unreached in ["127.0.0.1", "169.254.169.254", "198.18.0.1", "100.64.0.1"] {
            definitions.permission_sets[0]
                .permissions
                .push(Permission::Tcp(
                    TcpAccess::from_parts(unreached, &["1337".to_owned()]).unwrap(),
                ));
        }
        crate::state::shared_in_memory_with(definitions.policy().unwrap(), definitions)
    }

    /// A server granted by its address is reached there, on the ports granted, and nothing
    /// is resolved for it; no other address is, whatever is granted by name.
    #[tokio::test]
    async fn an_address_is_reached_where_a_grant_names_it_and_the_port() {
        let f = fixture_on(by_address(false), Ok(answer(vec![])), vec![], vec![]).await;
        let connection = f
            .handler
            .connect(target(DEV_IP, &PUBLIC.to_string(), 1337))
            .await
            .unwrap();
        let mut stream = connection.tunnel().unwrap();
        let (mut accepted, _) = f.listener.accept().await.unwrap();
        // A server that speaks first, as many do.
        accepted.write_all(b"hi").await.unwrap();
        let mut buf = [0; 2];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hi");
        // Plain HTTP that the proxy forwards, on port 80 and on another.
        for port in [80, 8080] {
            let http = Target {
                kind: TargetKind::Http,
                ..target(DEV_IP, &PUBLIC.to_string(), port)
            };
            let connection = f.handler.connect(http).await.unwrap();
            assert!(
                matches!(connection, Connection::Tunnel(_)),
                "{connection:?}"
            );
        }
        let reached = [1337, 80, 8080].map(|port| SocketAddr::from((PUBLIC, port)));
        assert_eq!(*f.dialed.lock().unwrap(), reached);

        // Another port, another address, another environment; an address on a private network
        // that is not granted; and addresses that are neither public nor on a private
        // network, granted or not.
        for (peer, host, port, why) in [
            (
                DEV_IP,
                PUBLIC.to_string(),
                1338,
                "port 1338 of 93.184.216.34",
            ),
            (DEV_IP, PUBLIC.to_string(), 443, "port 443 of 93.184.216.34"),
            (DEV_IP, PUBLIC_2.to_string(), 1337, "is not granted"),
            (STRANGER_IP, PUBLIC.to_string(), 1337, "is not granted"),
            (
                DEV_IP,
                "10.20.0.3".to_owned(),
                1337,
                "port 1337 of 10.20.0.3 is not granted",
            ),
            (DEV_IP, "127.0.0.1".to_owned(), 1337, "connect by name"),
            (
                DEV_IP,
                "169.254.169.254".to_owned(),
                1337,
                "connect by name",
            ),
            (DEV_IP, "198.18.0.1".to_owned(), 1337, "connect by name"),
            (DEV_IP, "100.64.0.1".to_owned(), 1337, "connect by name"),
            (
                DEV_IP,
                "[::ffff:93.184.216.34]".to_owned(),
                1337,
                "connect by name",
            ),
        ] {
            let rejection = f
                .handler
                .connect(target(peer, &host, port))
                .await
                .unwrap_err();
            assert_eq!(rejection.status, StatusCode::FORBIDDEN, "{host}:{port}");
            assert!(
                rejection.reason.contains(why),
                "{host}:{port}: {}",
                rejection.reason
            );
        }
        assert_eq!(f.dialed.lock().unwrap().len(), 3);
        assert!(f.handler.origins.resolver.seen.lock().unwrap().is_empty());

        let log = logged(&f.log, "dev");
        for port in [80, 1337, 8080] {
            assert!(
                log.contains(&(Outcome::Allowed, format!("{PUBLIC}:{port}"), String::new())),
                "{log:?}"
            );
        }
        // What to ask for is told from the address: the log gives no advice of its own.
        let refused = f.log.entries(&EnvironmentId::new("dev").unwrap(), None);
        let refused = refused
            .iter()
            .find(|entry| entry.target == format!("{PUBLIC_2}:1337"))
            .unwrap();
        assert_eq!(refused.reason, "connected by address, which is not granted");
        assert_eq!(refused.advice, None);
    }

    /// An address ProxyBox hands out stands for its name, even where it is from a public
    /// range and granted as an address.
    #[tokio::test]
    async fn an_address_from_the_book_is_never_one_granted_by_address() {
        let book = crate::addresses::AddressBook::in_memory("93.184.216.0/24".parse().unwrap());
        let f = fixture_on(by_address(false), Ok(answer(vec![])), vec![], vec![]).await;
        let handler = f.handler.with_tcp_addresses(Arc::new(Mutex::new(book)));
        let rejection = handler
            .connect(target(DEV_IP, &PUBLIC.to_string(), 1337))
            .await
            .unwrap_err();
        assert!(
            rejection.reason.contains("stands for no name"),
            "{}",
            rejection.reason
        );
        assert!(f.dialed.lock().unwrap().is_empty());
    }

    /// The grant for an address decides even where it was learnt to be a Cloud SQL instance's
    /// on the internet (`PRIMARY`): that the instance is not granted takes nothing away.
    #[tokio::test]
    async fn a_granted_address_is_reached_even_where_an_instance_was_learnt() {
        let addresses = Arc::new(crate::cloudsql::Addresses::new());
        addresses.learn(
            &"proj:asia-northeast1:main".parse().unwrap(),
            &[(PUBLIC.into(), crate::cloudsql::Kind::Primary)],
            Timestamp::now(),
        );
        let f = fixture_on(by_address(false), Ok(answer(vec![])), vec![], vec![]).await;
        let handler = f.handler.with_cloudsql(addresses);
        handler
            .connect(target(DEV_IP, &PUBLIC.to_string(), 1337))
            .await
            .unwrap();
        let rejection = handler
            .connect(target(DEV_IP, &PUBLIC.to_string(), 3307))
            .await
            .unwrap_err();
        assert!(
            rejection.reason.contains("takes a cloudsql grant"),
            "{}",
            rejection.reason
        );
        assert_eq!(
            *f.dialed.lock().unwrap(),
            [SocketAddr::from((PUBLIC, 1337))]
        );
    }

    /// `dev`, alice's, which holds raw TCP to the address `host` on 1337 and 3307; and
    /// whatever `extra` defines.
    fn granted_address(host: Ipv4Addr, extra: &str) -> SharedPolicy {
        let definitions = crate::definitions::DefinitionsFile::parse(&format!(
            r#"
[permission_sets.ctf]
tcp = [{{ domain = "{host}", ports = [1337, 3307] }}]

[users.alice]
permission_sets = ["ctf"]

[environments.dev]
owner = "user:alice"
addresses = ["{DEV_IP}/32"]

{extra}
"#
        ))
        .unwrap()
        .into_definitions()
        .unwrap();
        crate::state::shared_in_memory_with(definitions.policy().unwrap(), definitions)
    }

    /// An environment is not reached by its address, whatever grants the address: neither by
    /// another, which takes its name and the port it opens, nor by itself. There is nothing
    /// to ask for, and the log says so.
    #[tokio::test]
    async fn an_environments_address_is_never_one_granted_by_address() {
        let policy = granted_address(
            PUBLIC,
            &format!(
                r#"
[users.bob]

[environments.closed]
owner = "user:bob"
addresses = ["{PUBLIC}/32"]
"#
            ),
        );
        let f = fixture_on(policy, Ok(answer(vec![])), vec![], vec![]).await;
        for (kind, port) in [
            (TargetKind::Tunnel, 1337),
            (TargetKind::Tunnel, 3307),
            (TargetKind::Http, 1337),
        ] {
            let rejection = f
                .handler
                .connect(Target {
                    kind,
                    ..target(DEV_IP, &PUBLIC.to_string(), port)
                })
                .await
                .unwrap_err();
            assert!(
                rejection
                    .reason
                    .starts_with("connect by name, not by address ("),
                "{}",
                rejection.reason
            );
        }
        assert!(
            f.dialed.lock().unwrap().is_empty(),
            "{:?}",
            f.dialed.lock().unwrap()
        );
        let refused = f.log.entries(&EnvironmentId::new("dev").unwrap(), None);
        assert_eq!(refused.len(), 2, "{refused:?}");
        for entry in refused {
            let advice = entry.advice.unwrap();
            assert!(advice.contains("no environment's"), "{advice}");
        }
    }

    /// An address from an earlier range of the book's goes on standing for its name, even
    /// where it is granted as an address.
    #[tokio::test]
    async fn an_address_from_an_earlier_range_of_the_book_still_stands_for_its_name() {
        let store = Arc::new(mondenkind_store::Store::open_in_memory().unwrap());
        let name = DomainName::parse("db.example.net").unwrap();
        store.record_tcp_address(PUBLIC, &name).unwrap();
        let book =
            crate::addresses::AddressBook::load(store, "198.18.0.0/16".parse().unwrap()).unwrap();
        assert_eq!(book.name_of(PUBLIC), Some(&name));
        let f = fixture_on(
            granted_address(PUBLIC, ""),
            Ok(answer(vec![])),
            vec![],
            vec![],
        )
        .await;
        let handler = f.handler.with_tcp_addresses(Arc::new(Mutex::new(book)));
        let rejection = handler
            .connect(target(DEV_IP, &PUBLIC.to_string(), 1337))
            .await
            .unwrap_err();
        assert!(
            rejection.reason.contains("port 1337 of db.example.net"),
            "{}",
            rejection.reason
        );
        assert!(
            f.dialed.lock().unwrap().is_empty(),
            "{:?}",
            f.dialed.lock().unwrap()
        );
    }

    /// The address of a Cloud SQL instance in its VPC (`PRIVATE`) is no server's on the
    /// internet, whatever its range: it takes a `cloudsql` grant, and no other will do.
    #[tokio::test]
    async fn an_instances_private_address_is_never_one_granted_by_address() {
        let address = CLOUDSQL_PRIVATE_IN_A_PUBLIC_RANGE;
        let addresses = Arc::new(crate::cloudsql::Addresses::new());
        addresses.learn(
            &"proj:asia-northeast1:main".parse().unwrap(),
            &[(address.into(), crate::cloudsql::Kind::Private)],
            Timestamp::now(),
        );
        let f = fixture_on(
            granted_address(address, ""),
            Ok(answer(vec![])),
            vec![],
            vec![],
        )
        .await;
        let handler = f.handler.with_cloudsql(addresses);
        for port in [1337, 3307] {
            let rejection = handler
                .connect(target(DEV_IP, &address.to_string(), port))
                .await
                .unwrap_err();
            assert!(
                rejection.reason.contains("takes a cloudsql grant"),
                "{}",
                rejection.reason
            );
        }
        assert!(
            f.dialed.lock().unwrap().is_empty(),
            "{:?}",
            f.dialed.lock().unwrap()
        );
    }

    /// Where the environment holds both the instance and its private address, the connection
    /// stays on the instance's way: over ProxyBox's network, and not through the egress.
    #[tokio::test]
    async fn a_grant_for_an_instances_private_address_does_not_send_it_to_the_egress() {
        let address = CLOUDSQL_PRIVATE_IN_A_PUBLIC_RANGE;
        let to = SocketAddr::from((address, 3307));
        let (policy, addresses) = cloudsql_going_out(Some("jp"), &["jp"]);
        let mut definitions = read(&policy).definitions().clone();
        definitions
            .permission_sets
            .iter_mut()
            .find(|set| set.id.as_str() == "db")
            .unwrap()
            .permissions
            .push(mondenkind_core::Permission::Tcp(
                mondenkind_core::TcpAccess::from_parts(&address.to_string(), &["3307".to_owned()])
                    .unwrap(),
            ));
        let policy =
            crate::state::shared_in_memory_with(definitions.policy().unwrap(), definitions);
        let out = going_out(Ok(())).await;
        out.tailnet
            .add_internet(to, out.internet.local_addr().unwrap());
        let f = fixture_on(policy, Ok(answer(vec![])), vec![], vec![]).await;
        let handler = f
            .handler
            .with_cloudsql(addresses)
            .with_egresses(out.egresses.clone());
        handler
            .connect(target(DEV_IP, &address.to_string(), 3307))
            .await
            .unwrap();
        assert!(
            out.tailnet.dialed().is_empty(),
            "{:?}",
            out.tailnet.dialed()
        );
        assert_eq!(*f.dialed.lock().unwrap(), [to]);
    }

    /// An environment that goes out through an egress reaches a granted address from the
    /// egress node too, and in no other way.
    #[tokio::test]
    async fn a_granted_address_is_reached_through_the_egress_or_not_at_all() {
        let to = SocketAddr::from((PUBLIC, 1337));
        let out = going_out(Ok(())).await;
        out.tailnet
            .add_internet(to, out.internet.local_addr().unwrap());
        let f = fixture_on(by_address(true), Ok(answer(vec![])), vec![], vec![]).await;
        let handler = f.handler.with_egresses(out.egresses.clone());
        let connection = handler
            .connect(target(DEV_IP, &PUBLIC.to_string(), 1337))
            .await
            .unwrap();
        let mut stream = connection.tunnel().unwrap();
        let (mut accepted, _) = out.internet.accept().await.unwrap();
        stream.write_all(b"hi").await.unwrap();
        let mut buf = [0; 2];
        accepted.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hi");
        assert_eq!(
            out.tailnet.dialed(),
            [(JP_NODE.to_owned(), PUBLIC.to_string(), 1337)]
        );
        assert!(out.tailnet.looked_up().is_empty());
        assert!(f.dialed.lock().unwrap().is_empty());
        let targets: Vec<String> = dev_entries(&f.log, Outcome::Allowed)
            .into_iter()
            .map(|entry| entry.target)
            .collect();
        assert_eq!(targets.len(), 2, "{targets:?}");
        assert!(targets.contains(&"egress:jp".to_owned()), "{targets:?}");
        assert!(targets.contains(&to.to_string()), "{targets:?}");

        // The exit node offline: it fails, and is not made directly instead.
        let out = going_out(Err("jp-exit is offline")).await;
        let f = fixture_on(by_address(true), Ok(answer(vec![])), vec![], vec![]).await;
        let handler = f.handler.with_egresses(out.egresses.clone());
        let rejection = handler
            .connect(target(DEV_IP, &PUBLIC.to_string(), 1337))
            .await
            .unwrap_err();
        assert_eq!(rejection.status, StatusCode::BAD_GATEWAY);
        assert!(f.dialed.lock().unwrap().is_empty());
        let failed = dev_entries(&f.log, Outcome::Failed);
        assert_eq!(failed.len(), 1, "{failed:?}");
        assert_eq!(failed[0].target, "egress:jp");
        assert_eq!(failed[0].example, Some(to.to_string()));
    }

    /// A server on a private network that the definitions grant by its address is reached
    /// there, on the ports granted, as a tunnel and as plain HTTP that the proxy forwards,
    /// and nothing is resolved for it. Another address of the network, or another port, is
    /// refused, and nothing is dialled for it; the log leaves what to make of that to the
    /// policy.
    #[tokio::test]
    async fn an_address_on_a_private_network_is_reached_where_the_definitions_grant_it() {
        let f = fixture_on(
            granted_address(ON_A_PRIVATE_NETWORK, ""),
            Ok(answer(vec![])),
            vec![],
            vec![],
        )
        .await;
        let host = ON_A_PRIVATE_NETWORK.to_string();
        let connection = f
            .handler
            .connect(target(DEV_IP, &host, 1337))
            .await
            .unwrap();
        let mut stream = connection.tunnel().unwrap();
        let (mut accepted, _) = f.listener.accept().await.unwrap();
        accepted.write_all(b"hi").await.unwrap();
        let mut buf = [0; 2];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hi");
        let connection = f
            .handler
            .connect(Target {
                kind: TargetKind::Http,
                ..target(DEV_IP, &host, 3307)
            })
            .await
            .unwrap();
        assert!(
            matches!(connection, Connection::Tunnel(_)),
            "{connection:?}"
        );
        assert_eq!(
            *f.dialed.lock().unwrap(),
            [
                SocketAddr::from((ON_A_PRIVATE_NETWORK, 1337)),
                SocketAddr::from((ON_A_PRIVATE_NETWORK, 3307)),
            ]
        );

        for (peer, host, port, why) in [
            (
                DEV_IP,
                host.as_str(),
                1338,
                "port 1338 of 192.168.10.5 is not granted",
            ),
            (
                DEV_IP,
                "192.168.10.6",
                1337,
                "port 1337 of 192.168.10.6 is not granted",
            ),
            (STRANGER_IP, host.as_str(), 1337, "is not granted"),
        ] {
            let rejection = f
                .handler
                .connect(target(peer, host, port))
                .await
                .unwrap_err();
            assert_eq!(rejection.status, StatusCode::FORBIDDEN, "{host}:{port}");
            assert!(
                rejection.reason.contains(why),
                "{host}:{port}: {}",
                rejection.reason
            );
        }
        assert_eq!(f.dialed.lock().unwrap().len(), 2);
        assert!(f.handler.origins.resolver.seen.lock().unwrap().is_empty());
        let entries = f.log.entries(&EnvironmentId::new("dev").unwrap(), None);
        let refused = entries
            .iter()
            .find(|entry| entry.target == "192.168.10.6:1337")
            .unwrap();
        assert_eq!(refused.reason, "connected by address, which is not granted");
        assert_eq!(refused.advice, None);
    }

    /// An address on a private network that an approval of the address by itself names, as
    /// an older ProxyBox took in a request, is not reached: the definitions alone grant such
    /// an address.
    #[tokio::test]
    async fn an_address_on_a_private_network_asked_for_by_itself_is_not_reached() {
        use mondenkind_core::{PermissionRequest, RequestId, RequestedItem};
        use mondenkind_store::audit::Via;

        let policy = granted_address(PUBLIC, "");
        let request = RequestId::new("r1").unwrap();
        {
            let mut state = crate::state::write(&policy);
            let access = mondenkind_core::TcpAccess::from_parts(
                &ON_A_PRIVATE_NETWORK.to_string(),
                &["8888".to_owned()],
            )
            .unwrap();
            state
                .submit_request(
                    PermissionRequest::new(
                        request.clone(),
                        EnvironmentId::new("dev").unwrap(),
                        vec![RequestedItem::Permission(mondenkind_core::Permission::Tcp(
                            access,
                        ))],
                        "the tool",
                        None,
                        Timestamp::now(),
                    )
                    .unwrap(),
                )
                .unwrap();
            state
                .approve_request(
                    &request,
                    &mondenkind_core::UserId::new("alice").unwrap(),
                    Timestamp::now(),
                    None,
                    Via::AdminApi,
                )
                .unwrap();
        }
        let f = fixture_on(policy, Ok(answer(vec![])), vec![], vec![]).await;
        let rejection = f
            .handler
            .connect(target(DEV_IP, &ON_A_PRIVATE_NETWORK.to_string(), 8888))
            .await
            .unwrap_err();
        assert!(
            rejection
                .reason
                .contains("port 8888 of 192.168.10.5 is not granted"),
            "{}",
            rejection.reason
        );
        assert!(f.dialed.lock().unwrap().is_empty());
    }

    /// An address on a private network is no address on the internet: where the environment
    /// goes out through an egress, a granted one is reached over ProxyBox's network all the
    /// same, as a declared upstream is, and not from the egress node, where it would be the
    /// exit node's network.
    #[tokio::test]
    async fn a_granted_address_on_a_private_network_does_not_go_out_through_the_egress() {
        let out = going_out(Ok(())).await;
        let f = fixture_on(by_address(true), Ok(answer(vec![])), vec![], vec![]).await;
        let handler = f.handler.with_egresses(out.egresses.clone());
        handler
            .connect(target(DEV_IP, &ON_A_PRIVATE_NETWORK.to_string(), 1337))
            .await
            .unwrap();
        assert!(
            out.tailnet.dialed().is_empty(),
            "{:?}",
            out.tailnet.dialed()
        );
        assert_eq!(
            *f.dialed.lock().unwrap(),
            [SocketAddr::from((ON_A_PRIVATE_NETWORK, 1337))]
        );
    }

    /// Where `main` was learnt to be: its public address (`PRIMARY`), and two private ones
    /// (`PRIVATE`), the second in a public range its VPC uses as its own.
    const CLOUDSQL_PUBLIC: Ipv4Addr = Ipv4Addr::new(34, 84, 1, 2);
    const CLOUDSQL_PRIVATE: Ipv4Addr = Ipv4Addr::new(10, 20, 0, 3);
    const CLOUDSQL_PRIVATE_IN_A_PUBLIC_RANGE: Ipv4Addr = Ipv4Addr::new(11, 20, 0, 3);
    const MAIN: &str = "cloudsql:proj:asia-northeast1:main";

    /// The Cloud SQL instance `main`, learnt at [`CLOUDSQL_PUBLIC`], [`CLOUDSQL_PRIVATE`] and
    /// [`CLOUDSQL_PRIVATE_IN_A_PUBLIC_RANGE`], which the set `db` alice holds gives `dev`; and the egresses of
    /// [`policy_going_out`](crate::access::tests::policy_going_out): `dev` goes out through
    /// `named`, when one is named, and alice holds the egresses `held` names, and may ask for
    /// the other.
    fn cloudsql_going_out(
        named: Option<&str>,
        held: &[&str],
    ) -> (SharedPolicy, Arc<crate::cloudsql::Addresses>) {
        use mondenkind_core::{
            Attachment, IsolatedEnvironment, Permission, PermissionSet, PermissionSetId, UserId,
        };
        use mondenkind_store::Definitions;

        let main: mondenkind_core::CloudSqlInstance = "proj:asia-northeast1:main".parse().unwrap();
        let egress = |name: &str| EgressName::new(name).unwrap();
        let set = |name: &str| PermissionSetId::new(name).unwrap();
        let alice = Principal::User(UserId::new("alice").unwrap());
        let dev = EnvironmentId::new("dev").unwrap();
        let mut environment = IsolatedEnvironment::new(dev.clone(), alice.clone());
        environment
            .addresses
            .insert(format!("{DEV_IP}/32").parse().unwrap());
        let (granted, requestable): (Vec<_>, Vec<_>) = ["jp", "vultr-sgp"]
            .into_iter()
            .partition(|name| held.contains(name));
        let egress_set = |name: &str| set(&format!("egress-{name}"));
        let mut permission_sets = vec![PermissionSet::new(
            set("db"),
            vec![Permission::CloudSql(main.clone())],
        )];
        permission_sets.extend(["jp", "vultr-sgp"].map(|name| {
            PermissionSet::new(egress_set(name), vec![Permission::Egress(egress(name))])
        }));
        let definitions = Definitions {
            permission_sets,
            attachments: BTreeMap::from([(
                alice,
                Attachment {
                    granted: std::iter::once(set("db"))
                        .chain(granted.into_iter().map(egress_set))
                        .collect(),
                    requestable: requestable.into_iter().map(egress_set).collect(),
                    selectable: Vec::new(),
                },
            )]),
            environments: vec![environment],
            egress: named.map(|name| (dev, egress(name))).into_iter().collect(),
            ..Definitions::default()
        };
        let policy =
            crate::state::shared_in_memory_with(definitions.policy().unwrap(), definitions);
        let addresses = Arc::new(crate::cloudsql::Addresses::new());
        use crate::cloudsql::Kind;
        addresses.learn(
            &main,
            &[
                (CLOUDSQL_PUBLIC.into(), Kind::Primary),
                (CLOUDSQL_PRIVATE.into(), Kind::Private),
                (CLOUDSQL_PRIVATE_IN_A_PUBLIC_RANGE.into(), Kind::Private),
            ],
            Timestamp::now(),
        );
        (policy, addresses)
    }

    /// Cloud SQL and egresses: a connection that is to go out through an egress (the
    /// environment's, or the one it chose) reaches an instance's public address from the
    /// egress node, through the exit node, by the address alone, as raw TCP to a host does.
    /// Its private addresses, which are not the internet, it reaches over the host's network
    /// as before: the one the Admin API said is private, whatever its range.
    #[tokio::test]
    async fn a_cloud_sql_instance_is_reached_through_the_egress_at_its_public_address() {
        let out = going_out(Ok(())).await;
        out.tailnet.add_internet(
            SocketAddr::from((CLOUDSQL_PUBLIC, 3307)),
            out.internet.local_addr().unwrap(),
        );
        let (policy, addresses) = cloudsql_going_out(Some("jp"), &["jp"]);
        let f = fixture_on(policy, Ok(answer(vec![])), vec![], vec![]).await;
        let handler = f
            .handler
            .with_egresses(out.egresses.clone())
            .with_cloudsql(addresses);

        // The public address: from the egress node, the bytes as they are.
        let connection = handler
            .connect(target(DEV_IP, &CLOUDSQL_PUBLIC.to_string(), 3307))
            .await
            .unwrap();
        let mut stream = connection.tunnel().unwrap();
        let (mut accepted, _) = out.internet.accept().await.unwrap();
        stream.write_all(b"hi").await.unwrap();
        let mut buf = [0; 2];
        accepted.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hi");
        // The private addresses: over the host's network, the one in a public range too, and
        // not tried at the egress node.
        for private in [CLOUDSQL_PRIVATE, CLOUDSQL_PRIVATE_IN_A_PUBLIC_RANGE] {
            let connection = handler
                .connect(target(DEV_IP, &private.to_string(), 3307))
                .await
                .unwrap();
            assert!(
                matches!(connection, Connection::Tunnel(_)),
                "{connection:?}"
            );
        }
        assert_eq!(
            out.tailnet.dialed(),
            [(JP_NODE.to_owned(), CLOUDSQL_PUBLIC.to_string(), 3307)]
        );
        assert_eq!(
            *f.dialed.lock().unwrap(),
            [
                SocketAddr::from((CLOUDSQL_PRIVATE, 3307)),
                SocketAddr::from((CLOUDSQL_PRIVATE_IN_A_PUBLIC_RANGE, 3307))
            ]
        );
        // Nothing is resolved, at the egress or by the host's resolver.
        assert!(out.tailnet.looked_up().is_empty());
        assert!(handler.origins.resolver.seen.lock().unwrap().is_empty());
        // The instance for each, and the egress for the one that went out through it.
        let allowed = dev_entries(&f.log, Outcome::Allowed);
        let count = |of: &str| {
            allowed
                .iter()
                .find(|entry| entry.target == of)
                .map(|entry| entry.count)
        };
        assert_eq!(allowed.len(), 2, "{allowed:?}");
        assert_eq!(count(MAIN), Some(3));
        assert_eq!(count("egress:jp"), Some(1));

        // An environment that names no egress: through the one a connection chooses, and
        // directly otherwise.
        let (policy, addresses) = cloudsql_going_out(None, &["jp"]);
        let f = fixture_on(policy, Ok(answer(vec![])), vec![], vec![]).await;
        let handler = f
            .handler
            .with_egresses(out.egresses.clone())
            .with_cloudsql(addresses);
        let choosing = Target {
            egress: Some("jp".to_owned()),
            ..target(DEV_IP, &CLOUDSQL_PUBLIC.to_string(), 3307)
        };
        handler.connect(choosing).await.unwrap();
        assert_eq!(out.tailnet.dialed().len(), 2);
        assert!(f.dialed.lock().unwrap().is_empty());
        handler
            .connect(target(DEV_IP, &CLOUDSQL_PUBLIC.to_string(), 3307))
            .await
            .unwrap();
        assert_eq!(out.tailnet.dialed().len(), 2);
        assert_eq!(
            *f.dialed.lock().unwrap(),
            [SocketAddr::from((CLOUDSQL_PUBLIC, 3307))]
        );
    }

    /// A Cloud SQL instance's public address, when the egress the connection is to go out
    /// through is not given to the environment: refused, and not reached directly instead.
    /// The log says which egress, and for which instance.
    #[tokio::test]
    async fn a_cloud_sql_instance_through_an_egress_not_granted_is_not_reached_directly() {
        let out = going_out(Ok(())).await;
        // `dev` is to go out through vultr-sgp, which alice may ask for but does not hold.
        let (policy, addresses) = cloudsql_going_out(Some("vultr-sgp"), &["jp"]);
        let f = fixture_on(policy, Ok(answer(vec![])), vec![], vec![]).await;
        let handler = f
            .handler
            .with_egresses(out.egresses.clone())
            .with_cloudsql(addresses);

        let rejection = handler
            .connect(target(DEV_IP, &CLOUDSQL_PUBLIC.to_string(), 3307))
            .await
            .unwrap_err();
        assert_eq!(rejection.status, StatusCode::FORBIDDEN);
        assert!(
            rejection
                .reason
                .starts_with("egress vultr-sgp is not granted to this environment"),
            "{}",
            rejection.reason
        );
        assert!(f.dialed.lock().unwrap().is_empty());
        assert!(out.tailnet.dialed().is_empty());
        let refused = dev_entries(&f.log, Outcome::Refused);
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert_eq!(refused[0].target, "egress:vultr-sgp");
        assert_eq!(refused[0].reason, "not granted");
        assert_eq!(refused[0].example.as_deref(), Some(MAIN));

        // The private addresses are not the internet: reached as before, whatever the egress.
        for private in [CLOUDSQL_PRIVATE, CLOUDSQL_PRIVATE_IN_A_PUBLIC_RANGE] {
            handler
                .connect(target(DEV_IP, &private.to_string(), 3307))
                .await
                .unwrap();
        }
        assert_eq!(
            *f.dialed.lock().unwrap(),
            [
                SocketAddr::from((CLOUDSQL_PRIVATE, 3307)),
                SocketAddr::from((CLOUDSQL_PRIVATE_IN_A_PUBLIC_RANGE, 3307))
            ]
        );
        assert!(out.tailnet.dialed().is_empty());
    }

    /// A Cloud SQL instance's public address, when the egress the connection is to go out
    /// through is not up: the connection fails, and is not made directly instead.
    #[tokio::test]
    async fn a_cloud_sql_instance_through_an_egress_that_is_not_up_is_not_reached_directly() {
        let connect = |out: Option<&GoingOut>| {
            let egresses = out.map(|out| out.egresses.clone());
            async move {
                let (policy, addresses) = cloudsql_going_out(Some("jp"), &["jp"]);
                let f = fixture_on(policy, Ok(answer(vec![])), vec![], vec![]).await;
                let mut handler = f.handler.with_cloudsql(addresses);
                if let Some(egresses) = egresses {
                    handler = handler.with_egresses(egresses);
                }
                let rejection = handler
                    .connect(target(DEV_IP, &CLOUDSQL_PUBLIC.to_string(), 3307))
                    .await
                    .unwrap_err();
                assert_eq!(rejection.status, StatusCode::BAD_GATEWAY);
                assert!(f.dialed.lock().unwrap().is_empty());
                let failed = dev_entries(&f.log, Outcome::Failed);
                assert_eq!(failed.len(), 1, "{failed:?}");
                assert_eq!(failed[0].target, "egress:jp");
                assert_eq!(failed[0].example.as_deref(), Some(MAIN));
                (rejection.reason, failed[0].reason.clone())
            }
        };

        // The exit node offline: the egress node tries, and gets nowhere.
        let out = going_out(Err("jp-exit is offline")).await;
        out.tailnet.add_internet(
            SocketAddr::from((CLOUDSQL_PUBLIC, 3307)),
            out.internet.local_addr().unwrap(),
        );
        assert_eq!(
            connect(Some(&out)).await,
            (
                "egress jp is not up; the connection does not go out another way".to_owned(),
                "egress jp is not up: jp-exit is offline".to_owned()
            )
        );
        // Its node not on the tailnet.
        let out = going_out(Ok(())).await;
        out.egresses.shutdown().await;
        assert_eq!(
            connect(Some(&out)).await.1,
            "egress jp is not up: its node is not on the tailnet"
        );
        assert!(out.tailnet.dialed().is_empty());
        // No egresses configured at all.
        assert_eq!(
            connect(None).await.1,
            "egress jp is not configured on this ProxyBox"
        );
    }

    /// After ProxyBox restarts, it knows neither the instances' addresses nor the
    /// environments' Google tokens. The connector's connection is refused, and so is its
    /// request for the settings with the token it got before; once it has a token made
    /// since, its next request for the settings teaches the address, and the connection
    /// after goes through.
    #[tokio::test]
    async fn after_a_restart_an_instance_is_reached_once_the_connector_has_a_new_token() {
        use mondenkind_core::{
            Attachment, DomainMatcher, IsolatedEnvironment, Permission, PermissionSet,
            PermissionSetId, UserId,
        };
        use mondenkind_store::Definitions;

        let main: mondenkind_core::CloudSqlInstance = "proj:asia-northeast1:main".parse().unwrap();
        let google: DomainMatcher = "*.googleapis.com".parse().unwrap();
        let alice = Principal::User(UserId::new("alice").unwrap());
        let dev = EnvironmentId::new("dev").unwrap();
        let mut environment = IsolatedEnvironment::new(dev.clone(), alice.clone());
        environment
            .addresses
            .insert(format!("{DEV_IP}/32").parse().unwrap());
        let definitions = Definitions {
            permission_sets: vec![PermissionSet::new(
                PermissionSetId::new("db").unwrap(),
                vec![
                    Permission::GcpHost(google),
                    Permission::CloudSql(main.clone()),
                ],
            )],
            attachments: BTreeMap::from([(
                alice,
                Attachment {
                    granted: vec![PermissionSetId::new("db").unwrap()],
                    requestable: Vec::new(),
                    selectable: Vec::new(),
                },
            )]),
            environments: vec![environment],
            ..Definitions::default()
        };
        let policy =
            crate::state::shared_in_memory_with(definitions.policy().unwrap(), definitions);
        // Just started: nothing learnt, no token known.
        let addresses = Arc::new(crate::cloudsql::Addresses::new());
        let requests =
            PolicyRequestHandler::new(policy.clone(), minter()).with_cloudsql(addresses.clone());
        let requests = PolicyRequestHandler {
            pinning: Arc::new(gcp_issuing()),
            ..requests
        };
        let f = fixture_on(policy, Ok(answer(vec![])), vec![], vec![]).await;
        let handler = f.handler.with_cloudsql(addresses);
        let peer = SocketAddr::from((DEV_IP, 40000));
        let settings = |token: &str| {
            let mut request = parts(
                "GET",
                "/sql/v1beta4/projects/proj/instances/main/connectSettings",
            );
            request
                .headers
                .insert("authorization", format!("Bearer {token}").parse().unwrap());
            request.extensions.insert(mondenkind_http::OverTls);
            request
        };
        let answer = br#"{"region": "asia-northeast1", "ipAddresses": [{"type": "PRIMARY", "ipAddress": "34.84.1.2"}]}"#;

        // The connector connects at the address it had, and is refused...
        let rejection = handler
            .connect(target(DEV_IP, "34.84.1.2", 3307))
            .await
            .unwrap_err();
        assert!(
            rejection.reason.contains("Admin API"),
            "{}",
            rejection.reason
        );
        // ...asks for the settings again with the token it got before, and is refused...
        let refused = requests
            .inspect(
                peer,
                crate::cloudsql::ADMIN_HOST,
                &mut settings("ya29.before"),
            )
            .await
            .unwrap_err();
        assert!(
            refused
                .reason
                .contains("ProxyBox does not recognize this credential for this environment"),
            "{}",
            refused.reason
        );
        assert!(
            handler
                .connect(target(DEV_IP, "34.84.1.2", 3307))
                .await
                .is_err()
        );

        // ...until it has a new token, which its exchange at STS teaches ProxyBox...
        assert_eq!(
            requests.pinning.learn(
                &dev,
                StatusCode::OK,
                br#"{"access_token": "ya29.after", "expires_in": 3600}"#,
                Timestamp::now(),
            ),
            crate::gcp::Learned::Credential
        );
        let mut asked = settings("ya29.after");
        requests
            .inspect(peer, crate::cloudsql::ADMIN_HOST, &mut asked)
            .await
            .unwrap();
        requests
            .response(
                peer,
                crate::cloudsql::ADMIN_HOST,
                &asked,
                StatusCode::OK,
                answer,
            )
            .await;
        // ...and the connection after goes through.
        let connection = handler
            .connect(target(DEV_IP, "34.84.1.2", 3307))
            .await
            .unwrap();
        assert!(
            matches!(connection, Connection::Tunnel(_)),
            "{connection:?}"
        );
        assert_eq!(
            *f.dialed.lock().unwrap(),
            [SocketAddr::from(([34, 84, 1, 2], 3307))]
        );
    }
}
