//! DNS access control: answers only the names the policy allows an environment to reach.

use std::sync::Arc;

use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{RData, Record, RecordType};
use jiff::Timestamp;
use mondenkind_core::{DomainName, EnvironmentDenied};
use mondenkind_dns::{QueryHandler, QueryRequest, QueryResponse, Resolver, ResponseCode};
use tracing::{debug, info, warn};

use crate::access::{Access, AccessDenied, SharedPolicy, authorize, tcp_covers};
use crate::addresses::{self, SharedAddressBook};
use crate::env_log::{EnvLog, Event, Subject, What};
use crate::environment_names::{EnvironmentNames, Named};
use crate::private_names::PrivateNames;
use crate::resolve::find_non_public_address;
use crate::state::read;
use crate::upstreams::Upstreams;

/// How long an answer from the address book may be cached. The mapping never changes, so
/// this only bounds how long a client keeps asking the wrong thing after a change of range.
const TCP_ADDRESS_TTL: u32 = 300;

/// A [`QueryHandler`] that consults the policy before forwarding a query upstream.
///
/// Queries are refused with `REFUSED` when the client is not a known environment, the name is not
/// well-formed, no grant covers the name, or the upstream answer contains an address that is not
/// public. The last rule keeps an environment from ever learning an address inside the private
/// network, whichever name points at it.
///
/// A name under the environments' domain is another environment's, and is ProxyBox's own to
/// answer: from the address book, to environments whose grants reach that environment, and
/// never by asking upstream.
///
/// A name that lives on the tailnet is answered from the address book to an environment
/// whose definition gives it a node there, up or not (a connection is what the node is
/// needed for), and refused to any other, whatever is asked about it.
///
/// A name an upstream is declared under is answered from the address book too, to the
/// environments granted it, and never by asking upstream: ProxyBox connects to the address
/// the configuration says, whatever a resolver would say of the name.
pub struct PolicyQueryHandler<R> {
    policy: SharedPolicy,
    resolver: R,
    /// Names granted over raw TCP are answered from here, not from upstream: raw TCP carries
    /// no name, so the address has to.
    tcp_addresses: Option<SharedAddressBook>,
    /// Names that live on the tailnet, whose real addresses are private and stay with
    /// ProxyBox: answered from the address book too, to the environments that have a node
    /// there, and to no others.
    private_names: Option<Arc<PrivateNames>>,
    /// Where what became of the environments' lookups is noted, for them to read.
    env_log: Arc<EnvLog>,
    /// The names environments have for one another.
    environment_names: EnvironmentNames,
    /// The hosts declared under names of ProxyBox's own.
    upstreams: Arc<Upstreams>,
}

impl<R: Resolver> PolicyQueryHandler<R> {
    pub fn new(policy: SharedPolicy, resolver: R) -> Self {
        Self {
            policy,
            resolver,
            tcp_addresses: None,
            private_names: None,
            env_log: Arc::new(EnvLog::new()),
            environment_names: EnvironmentNames::default(),
            upstreams: Arc::new(Upstreams::none()),
        }
    }

    /// Answers the names `upstreams` are declared under from the address book.
    pub fn with_upstreams(mut self, upstreams: Arc<Upstreams>) -> Self {
        self.upstreams = upstreams;
        self
    }

    /// Names environments under `names` rather than under the default domain.
    pub fn with_environment_names(mut self, names: EnvironmentNames) -> Self {
        self.environment_names = names;
        self
    }

    /// Notes what becomes of lookups in `log`, the environments' own.
    pub fn with_env_log(mut self, log: Arc<EnvLog>) -> Self {
        self.env_log = log;
        self
    }

    /// Answers names that live on the tailnet from the address book, so that the
    /// environment never learns the private addresses behind them.
    pub fn with_private_names(mut self, names: Arc<PrivateNames>) -> Self {
        self.private_names = Some(names);
        self
    }

    /// Answers names granted over raw TCP with addresses from `book`.
    pub fn with_tcp_addresses(mut self, book: SharedAddressBook) -> Self {
        self.tcp_addresses = Some(book);
        self
    }

    /// The answer for a name granted over raw TCP, or resolved over the tailnet: its address
    /// from the book for `A`, no address at all for `AAAA` (the book holds IPv4), nothing for
    /// any other type, which goes upstream as usual.
    async fn answer_from_book(
        &self,
        request: &QueryRequest,
        access: &Access,
    ) -> Option<QueryResponse> {
        let book = self.tcp_addresses.as_ref()?;
        if !matches!(request.query.query_type, RecordType::A | RecordType::AAAA) {
            return None;
        }
        let private = match &self.private_names {
            Some(names) => names.covers(&access.name).await,
            None => false,
        };
        if !private && !tcp_covers(&self.policy, &access.environment, &access.name) {
            return None;
        }
        let mut answers = Vec::new();
        if request.query.query_type == RecordType::A {
            match addresses::lock(book).address_for(&access.name) {
                Ok(address) => answers.push(Record::from_rdata(
                    request.query.name.clone(),
                    TCP_ADDRESS_TTL,
                    RData::A(A(address)),
                )),
                Err(error) => {
                    warn!(environment = %access.environment, name = %access.name, %error, "no address for a name granted over raw tcp");
                    return Some(QueryResponse {
                        rcode: ResponseCode::ServFail,
                        ..Default::default()
                    });
                }
            }
        }
        debug!(
            environment = %access.environment,
            name = %access.name,
            query_type = %request.query.query_type,
            answers = answers.len(),
            "answered from the tcp address book"
        );
        Some(QueryResponse {
            rcode: ResponseCode::NoError,
            answers,
            authority: Vec::new(),
        })
    }

    /// The answer for a name an upstream is declared under, which the environment was
    /// granted: its address from the book for `A`, and for any other type an answer that has
    /// nothing. Nothing for any other name.
    fn answer_upstream(&self, request: &QueryRequest, access: &Access) -> Option<QueryResponse> {
        self.upstreams.get(&access.name)?;
        let query = &request.query;
        let mut answers = Vec::new();
        if query.query_type == RecordType::A {
            let address = match &self.tcp_addresses {
                Some(book) => addresses::lock(book)
                    .address_for(&access.name)
                    .map_err(|e| e.to_string()),
                None => Err("no address book".to_owned()),
            };
            match address {
                Ok(address) => answers.push(Record::from_rdata(
                    query.name.clone(),
                    TCP_ADDRESS_TTL,
                    RData::A(A(address)),
                )),
                Err(error) => {
                    warn!(environment = %access.environment, name = %access.name, %error, "no address for an upstream's name");
                    self.env_log.record(
                        &access.environment,
                        Event::failed(
                            What::Dns,
                            Subject::host(access.name.clone(), None),
                            "no address left to stand for the name",
                        )
                        .advice("ProxyBox has run out of addresses for such names; tell the user"),
                    );
                    return Some(QueryResponse {
                        rcode: ResponseCode::ServFail,
                        ..Default::default()
                    });
                }
            }
        }
        debug!(
            environment = %access.environment,
            name = %access.name,
            query_type = %query.query_type,
            answers = answers.len(),
            "an upstream's name, answered from the address book"
        );
        let response = QueryResponse {
            rcode: ResponseCode::NoError,
            answers,
            authority: Vec::new(),
        };
        self.note(access, &response);
        Some(response)
    }

    /// The answer to a query for a name under the environments' domain; nothing for any
    /// other name. The environment the name stands for is answered from the address book
    /// when a grant of the asking environment reaches it as it is now; everything else under
    /// the domain is refused. Upstream is never asked: nothing there knows these names, and
    /// a grant for hosts, however wide, does not make one of them a host.
    fn answer_environment(&self, request: &QueryRequest) -> Option<QueryResponse> {
        let peer = request.peer;
        let query = &request.query;
        let name = DomainName::parse(&query.name.to_ascii()).ok()?;
        let other = match self.environment_names.classify(&name) {
            Named::Host => return None,
            Named::Environment(other) => Some(other),
            Named::Nothing => None,
        };
        // The policy is let go of before the address book is asked for: the connect handler
        // asks the policy with the book in hand, and the two must not wait for each other.
        let (asking, covered) = {
            let policy = read(&self.policy);
            let Some(asking) = policy.identify(peer.ip()).map(|e| e.id.clone()) else {
                warn!(%peer, name = %query.name, query_type = %query.query_type, "refused: unknown environment");
                return Some(refused());
            };
            let covered = other
                .as_ref()
                .map(|other| policy.environment_covered(&asking, other, Timestamp::now()));
            (asking, covered)
        };
        let (Some(other), Some(covered)) = (other, covered) else {
            info!(environment = %asking, %peer, %name, "refused: under the environments' domain, and no environment's name");
            let domain = self.environment_names.domain();
            self.env_log.record(
                &asking,
                Event::refused(What::Dns, Subject::host(name, None), "no environment's name")
                    .advice(format!(
                        "an environment is <its name>.{domain}, and nothing else is under {domain}; check the name"
                    )),
            );
            return Some(refused());
        };
        let grant = match covered {
            Ok(grant) => grant,
            Err(denied) => {
                info!(environment = %asking, %peer, %other, "refused: {denied}");
                let subject = Subject::environment(other, name, None);
                let event = match denied {
                    // Its access names the environment, so that it is told: no refusal,
                    // and nothing a permission would change.
                    EnvironmentDenied::NotThere => Event::failed(
                        What::Dns,
                        subject,
                        "the environment is not there now",
                    )
                    .advice(
                        "not a matter of permission: it is stopped, or its name has passed to another owner; try again later, or tell the user",
                    ),
                    _ => Event::refused(What::Dns, subject, "not granted"),
                };
                self.env_log.record(&asking, event);
                return Some(refused());
            }
        };
        let subject = Subject::environment(other.clone(), name.clone(), None);
        let mut answers = Vec::new();
        if query.query_type == RecordType::A {
            let address = match &self.tcp_addresses {
                Some(book) => addresses::lock(book)
                    .address_for(&name)
                    .map_err(|e| e.to_string()),
                None => Err("no address book".to_owned()),
            };
            match address {
                Ok(address) => answers.push(Record::from_rdata(
                    query.name.clone(),
                    TCP_ADDRESS_TTL,
                    RData::A(A(address)),
                )),
                Err(error) => {
                    warn!(environment = %asking, %other, %error, "no address for an environment's name");
                    self.env_log.record(
                        &asking,
                        Event::failed(What::Dns, subject, "no address left to stand for the name")
                            .advice(
                                "ProxyBox has run out of addresses for such names; tell the user",
                            ),
                    );
                    return Some(QueryResponse {
                        rcode: ResponseCode::ServFail,
                        ..Default::default()
                    });
                }
            }
        }
        debug!(
            environment = %asking,
            %peer,
            %other,
            query_type = %query.query_type,
            provenance = ?grant.provenance,
            answers = answers.len(),
            "allowed: an environment's name, answered from the address book"
        );
        self.env_log
            .record(&asking, Event::allowed(What::Dns, subject));
        // An address for `A`, and for any other type an answer that has nothing: the name is
        // there, and has no such record.
        Some(QueryResponse {
            rcode: ResponseCode::NoError,
            answers,
            authority: Vec::new(),
        })
    }

    fn authorize(&self, request: &QueryRequest) -> Result<Access, AccessDenied> {
        let peer = request.peer;
        let query = &request.query;
        let result = authorize(&self.policy, peer.ip(), &query.name.to_ascii());
        match &result {
            Ok(access) => debug!(
                environment = %access.environment,
                %peer,
                name = %access.name,
                query_type = %query.query_type,
                provenance = ?access.grant.provenance,
                "allowed"
            ),
            Err(denied @ AccessDenied::UnknownEnvironment) => {
                warn!(%peer, name = %query.name, query_type = %query.query_type, "refused: {denied}");
            }
            Err(denied) => {
                info!(%peer, name = %query.name, query_type = %query.query_type, "refused: {denied}");
                if let Ok(name) = DomainName::parse(&query.name.to_ascii())
                    && let Some(environment) = read(&self.policy).identify(peer.ip())
                {
                    self.env_log.record(
                        &environment.id,
                        Event::refused(What::Dns, Subject::host(name, None), "not granted"),
                    );
                }
            }
        }
        result
    }

    /// Notes what became of an allowed lookup: answered, or why not.
    fn note(&self, access: &Access, response: &QueryResponse) {
        let subject = Subject::host(access.name.clone(), None);
        let event = match response.rcode {
            ResponseCode::NoError => Event::allowed(What::Dns, subject),
            ResponseCode::NXDomain => {
                Event::failed(What::Dns, subject, "name does not exist").advice("check the name")
            }
            _ => Event::failed(What::Dns, subject, "name resolution failed")
                .advice("ProxyBox's resolver did not answer; try again later"),
        };
        self.env_log.record(&access.environment, event);
    }

    /// Whether the name lives on the tailnet and the environment has no node there by its
    /// definition: such a name is nothing of the environment's, whatever is asked about it.
    async fn off_the_tailnet(&self, access: &Access) -> bool {
        let Some(names) = &self.private_names else {
            return false;
        };
        if !names.covers(&access.name).await {
            return false;
        }
        let has_a_node = read(&self.policy)
            .definitions()
            .nodes
            .contains_key(&access.environment);
        !has_a_node
    }
}

impl<R: Resolver> QueryHandler for PolicyQueryHandler<R> {
    async fn handle(&self, request: QueryRequest) -> QueryResponse {
        if let Some(response) = self.answer_environment(&request) {
            return response;
        }
        let Ok(access) = self.authorize(&request) else {
            return refused();
        };
        // Before anything else is made of the name: the configuration says where it leads.
        if let Some(response) = self.answer_upstream(&request, &access) {
            return response;
        }
        // Refused here rather than left to fall through: upstream would answer for the name
        // as the public DNS knows it, which may be another host altogether.
        if self.off_the_tailnet(&access).await {
            info!(environment = %access.environment, name = %access.name, query_type = %request.query.query_type, "refused: the name lives on the tailnet, and the environment has no node there");
            self.env_log.record(
                &access.environment,
                crate::tailnet::off_the_tailnet(
                    What::Dns,
                    Subject::host(access.name.clone(), None),
                ),
            );
            return refused();
        }
        if let Some(response) = self.answer_from_book(&request, &access).await {
            if response.rcode == ResponseCode::ServFail {
                self.env_log.record(
                    &access.environment,
                    Event::failed(
                        What::Dns,
                        Subject::host(access.name.clone(), None),
                        "no address left to stand for the name",
                    )
                    .advice("ProxyBox has run out of addresses for such names; tell the user"),
                );
            } else {
                self.note(&access, &response);
            }
            return response;
        }
        let environment = &access.environment;

        match self.resolver.resolve(&request.query).await {
            Ok(response) => match find_non_public_address(&response) {
                None => {
                    self.note(&access, &response);
                    response
                }
                Some(bad) => {
                    warn!(
                        %environment,
                        name = %bad.name,
                        address = %bad.address,
                        "refused: answer contains a non-public address"
                    );
                    self.env_log.record(
                        environment,
                        Event::refused(
                            What::Dns,
                            Subject::host(access.name.clone(), None),
                            "resolves to a private address",
                        )
                        .advice("hosts on private networks are not reached this way"),
                    );
                    refused()
                }
            },
            Err(error) => {
                warn!(%environment, name = %request.query.name, %error, "upstream resolution failed");
                let response = QueryResponse {
                    rcode: ResponseCode::ServFail,
                    ..Default::default()
                };
                self.note(&access, &response);
                response
            }
        }
    }
}

fn refused() -> QueryResponse {
    QueryResponse {
        rcode: ResponseCode::Refused,
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};

    use hickory_proto::op::Query;
    use hickory_proto::rr::{Name, RecordType};
    use mondenkind_dns::Transport;

    use mondenkind_core::EnvironmentId;

    use super::*;
    use crate::access::tests::{DEV_IP, STRANGER_IP, policy, policy_with_dev_node};
    use crate::resolve::tests::{Failed, FakeResolver, a, aaaa, answer, cname, record};

    fn handler(result: Result<QueryResponse, Failed>) -> PolicyQueryHandler<FakeResolver> {
        PolicyQueryHandler::new(policy(), FakeResolver::new([(RecordType::A, result)]))
    }

    fn request(peer: Ipv4Addr, name: &str, query_type: RecordType) -> QueryRequest {
        QueryRequest {
            query: Query::query(Name::from_ascii(name).unwrap(), query_type),
            peer: SocketAddr::from((peer, 40000)),
            transport: Transport::Udp,
        }
    }

    const PUBLIC: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);

    #[tokio::test]
    async fn allowed_names_are_forwarded_and_answered() {
        let upstream = answer(vec![a("www.example.com.", PUBLIC)]);
        let handler = handler(Ok(upstream.clone()));

        let response = handler
            .handle(request(DEV_IP, "WWW.example.com.", RecordType::A))
            .await;

        assert_eq!(response, upstream);
        let seen = handler.resolver.seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].name, Name::from_ascii("WWW.example.com.").unwrap());
        assert_eq!(seen[0].query_type, RecordType::A);
    }

    #[tokio::test]
    async fn names_granted_over_tcp_are_answered_from_the_book() {
        let book = std::sync::Arc::new(std::sync::Mutex::new(
            crate::addresses::AddressBook::in_memory("198.18.0.0/16".parse().unwrap()),
        ));
        let handler = handler(Ok(answer(vec![a("db.example.net.", PUBLIC)])))
            .with_tcp_addresses(book.clone());

        let response = handler
            .handle(request(DEV_IP, "DB.example.net.", RecordType::A))
            .await;
        assert_eq!(response.rcode, ResponseCode::NoError);
        assert_eq!(response.answers.len(), 1);
        assert_eq!(response.answers[0].name.to_ascii(), "DB.example.net.");
        assert_eq!(response.answers[0].ttl, TCP_ADDRESS_TTL);
        assert_eq!(
            response.answers[0].data,
            RData::A(A(Ipv4Addr::new(198, 18, 0, 1)))
        );
        // The same address every time, and nothing for IPv6; upstream is never asked.
        let again = handler
            .handle(request(DEV_IP, "db.example.net.", RecordType::A))
            .await;
        assert_eq!(again.answers[0].data, response.answers[0].data);
        let v6 = handler
            .handle(request(DEV_IP, "db.example.net.", RecordType::AAAA))
            .await;
        assert_eq!(v6.rcode, ResponseCode::NoError);
        assert!(v6.answers.is_empty());
        assert!(handler.resolver.seen.lock().unwrap().is_empty());
        assert_eq!(
            book.lock()
                .unwrap()
                .name_of(Ipv4Addr::new(198, 18, 0, 1))
                .map(ToString::to_string),
            Some("db.example.net".to_owned())
        );

        // Names reached over HTTP(S) only keep their real addresses.
        let handler = handler.with_tcp_addresses(book);
        let upstream = answer(vec![a("www.example.com.", PUBLIC)]);
        let handler = PolicyQueryHandler {
            resolver: FakeResolver::new([(RecordType::A, Ok(upstream.clone()))]),
            ..handler
        };
        let response = handler
            .handle(request(DEV_IP, "www.example.com.", RecordType::A))
            .await;
        assert_eq!(response, upstream);
    }

    #[tokio::test]
    async fn an_upstreams_name_is_answered_from_the_book_and_never_asked_upstream() {
        let (_, ca) = crate::upstreams::tests::authority_file();
        let config = crate::config::Config::parse(&format!(
            "[upstreams.kubernetes]\nname = \"kube.example.com\"\naddress = \"10.43.0.1:443\"\nca_file = {ca:?}\n"
        ))
        .unwrap();
        let upstreams = Arc::new(Upstreams::load(&config.upstreams, |_| None).unwrap());
        let book = Arc::new(std::sync::Mutex::new(
            crate::addresses::AddressBook::in_memory("198.18.0.0/16".parse().unwrap()),
        ));
        // Upstream would say the name is somewhere else, a private address at that.
        let handler = handler(Ok(answer(vec![a(
            "kube.example.com.",
            Ipv4Addr::new(10, 9, 9, 9),
        )])))
        .with_tcp_addresses(book.clone())
        .with_upstreams(upstreams);

        // `dev` is granted *.example.com: the name is answered with the book's address.
        let response = handler
            .handle(request(DEV_IP, "Kube.example.com.", RecordType::A))
            .await;
        assert_eq!(response.rcode, ResponseCode::NoError);
        assert_eq!(response.answers.len(), 1, "{response:?}");
        assert_eq!(
            response.answers[0].data,
            RData::A(A(Ipv4Addr::new(198, 18, 0, 1)))
        );
        // No other address, of either family or any other record.
        for query_type in [RecordType::AAAA, RecordType::TXT, RecordType::HTTPS] {
            let response = handler
                .handle(request(DEV_IP, "kube.example.com.", query_type))
                .await;
            assert_eq!(response.rcode, ResponseCode::NoError, "{query_type}");
            assert!(response.answers.is_empty(), "{query_type}: {response:?}");
        }
        assert!(handler.resolver.seen.lock().unwrap().is_empty());
        // An environment the name is not granted to is refused it, as any name.
        let response = handler
            .handle(request(STRANGER_IP, "kube.example.com.", RecordType::A))
            .await;
        assert_eq!(response, refused());
        // Other names are as before: asked upstream.
        let response = handler
            .handle(request(DEV_IP, "www.example.com.", RecordType::A))
            .await;
        assert_eq!(response, refused(), "a private address is refused as ever");
        assert_eq!(handler.resolver.seen.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn the_bastion_is_answered_from_the_book_to_an_environment_that_holds_a_role() {
        use crate::access::tests::{BASTION, HOLDER_IP, IDLE_IP, with_bastion};

        let asked = format!("{BASTION}.");
        let upstream = answer(vec![a(&asked, PUBLIC)]);
        let handler = |told: bool| {
            let book = std::sync::Arc::new(std::sync::Mutex::new(
                crate::addresses::AddressBook::in_memory("198.18.0.0/16".parse().unwrap()),
            ));
            let resolver = FakeResolver::new([(RecordType::A, Ok(upstream.clone()))]);
            PolicyQueryHandler::new(with_bastion(told), resolver).with_tcp_addresses(book)
        };

        // The environment that holds a role connects to the bastion over raw TCP, which
        // carries no name: the name is answered with an address that stands for it, and
        // upstream is not asked.
        let told = handler(true);
        let response = told.handle(request(HOLDER_IP, &asked, RecordType::A)).await;
        assert_eq!(response.rcode, ResponseCode::NoError);
        assert_eq!(response.answers.len(), 1, "{response:?}");
        assert_eq!(
            response.answers[0].data,
            RData::A(A(Ipv4Addr::new(198, 18, 0, 1)))
        );
        assert_eq!(response.answers[0].ttl, TCP_ADDRESS_TTL);
        assert!(told.resolver.seen.lock().unwrap().is_empty());
        // The environment that holds none, and reaches the host over HTTP(S), is answered
        // as for any host: from upstream.
        let response = told.handle(request(IDLE_IP, &asked, RecordType::A)).await;
        assert_eq!(response, upstream);
        assert_eq!(told.resolver.seen.lock().unwrap().len(), 1);

        // Where the policy was not told where the bastion is, a role resolves nothing.
        let untold = handler(false);
        let response = untold
            .handle(request(HOLDER_IP, &asked, RecordType::A))
            .await;
        assert_eq!(response, refused());
        assert!(untold.resolver.seen.lock().unwrap().is_empty());
    }

    /// ProxyBox's node on a tailnet whose split DNS covers `com`, and an address book.
    async fn on_the_tailnet() -> (Arc<PrivateNames>, SharedAddressBook) {
        use mondenkind_tailnet::fake::FakeTailnet;
        use mondenkind_tailnet::{NodeConfig, Tailnet};

        let tailnet = FakeTailnet::new();
        tailnet.set_dns_suffixes(&["com"]);
        let node = tailnet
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
                Some("tskey-test".into()),
            )
            .await
            .unwrap();
        let book = Arc::new(std::sync::Mutex::new(
            crate::addresses::AddressBook::in_memory("198.18.0.0/16".parse().unwrap()),
        ));
        (Arc::new(PrivateNames::new(node)), book)
    }

    #[tokio::test]
    async fn names_on_the_tailnet_are_answered_from_the_book_to_an_environment_with_a_node() {
        let (split, book) = on_the_tailnet().await;
        // `dev`'s definition gives it a node, which need not be up to be answered: the node
        // is what a connection takes.
        let handler = PolicyQueryHandler::new(
            policy_with_dev_node(),
            FakeResolver::new([(
                RecordType::A,
                Ok(answer(vec![a("www.example.com.", PUBLIC)])),
            )]),
        )
        .with_tcp_addresses(book)
        .with_private_names(split);

        // Granted (the web set) and private: the book answers, upstream is never asked, and
        // the name is not resolved either; that happens when ProxyBox connects.
        let response = handler
            .handle(request(DEV_IP, "www.example.com.", RecordType::A))
            .await;
        assert_eq!(response.rcode, ResponseCode::NoError);
        assert_eq!(
            response.answers[0].data,
            RData::A(A(Ipv4Addr::new(198, 18, 0, 1)))
        );
        assert!(handler.resolver.seen.lock().unwrap().is_empty());
        // Not granted: refused, private or not.
        let response = handler
            .handle(request(DEV_IP, "other.com.", RecordType::A))
            .await;
        assert_eq!(response, refused());
    }

    #[tokio::test]
    async fn names_on_the_tailnet_are_refused_to_an_environment_without_a_node() {
        use crate::env_log::{EnvLog, Outcome};

        let (split, book) = on_the_tailnet().await;
        let log = Arc::new(EnvLog::new());
        let handler = handler(Ok(answer(vec![a("www.example.com.", PUBLIC)])))
            .with_tcp_addresses(book)
            .with_private_names(split)
            .with_env_log(log.clone());

        // Granted, and on the tailnet: refused whatever is asked, and upstream is not asked
        // for what the public DNS makes of the name.
        for query_type in [RecordType::A, RecordType::AAAA, RecordType::TXT] {
            let response = handler
                .handle(request(DEV_IP, "www.example.com.", query_type))
                .await;
            assert_eq!(response, refused(), "{query_type}");
        }
        assert!(handler.resolver.seen.lock().unwrap().is_empty());
        let dev = EnvironmentId::new("dev").unwrap();
        let entries = log.entries(&dev, None);
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].outcome, Outcome::Refused);
        assert_eq!(entries[0].count, 3);
        assert_eq!(
            entries[0].reason,
            "lives on the tailnet, and this environment has no node there"
        );
        assert!(
            entries[0]
                .advice
                .as_deref()
                .is_some_and(|advice| advice.starts_with("not a matter of permission")),
            "{entries:?}"
        );
        // A name nobody granted is refused as that, and says nothing of the tailnet.
        let response = handler
            .handle(request(DEV_IP, "other.com.", RecordType::A))
            .await;
        assert_eq!(response, refused());
        let other = log
            .entries(&dev, None)
            .into_iter()
            .find(|entry| entry.target.starts_with("other.com"))
            .unwrap();
        assert_eq!(other.reason, "not granted");
    }

    #[tokio::test]
    async fn what_became_of_lookups_is_noted_for_the_environment() {
        use crate::env_log::{EnvLog, Outcome};

        let policy = policy();
        let log = Arc::new(EnvLog::new());
        let dev = read(&policy).identify(DEV_IP.into()).unwrap().id.clone();
        for (result, name) in [
            (
                Ok(answer(vec![a("www.example.com.", PUBLIC)])),
                "www.example.com.",
            ),
            (
                Ok(answer(vec![a(
                    "www.example.com.",
                    Ipv4Addr::new(10, 0, 0, 1),
                )])),
                "www.example.com.",
            ),
            (
                Ok(QueryResponse {
                    rcode: ResponseCode::NXDomain,
                    ..Default::default()
                }),
                "www.example.com.",
            ),
            (Err(Failed), "www.example.com."),
            (Ok(answer(vec![])), "example.org."),
        ] {
            let handler = PolicyQueryHandler::new(
                policy.clone(),
                FakeResolver::new([(RecordType::A, result)]),
            )
            .with_env_log(log.clone());
            handler.handle(request(DEV_IP, name, RecordType::A)).await;
            handler
                .handle(request(STRANGER_IP, name, RecordType::A))
                .await;
        }
        let mut seen: Vec<(Outcome, String, String)> = log
            .entries(&dev, None)
            .into_iter()
            .map(|e| (e.outcome, e.target, e.reason))
            .collect();
        seen.sort();
        assert_eq!(
            seen,
            vec![
                (
                    Outcome::Refused,
                    "example.org".to_owned(),
                    "not granted".to_owned()
                ),
                (
                    Outcome::Refused,
                    "www.example.com".to_owned(),
                    "resolves to a private address".to_owned()
                ),
                (
                    Outcome::Failed,
                    "www.example.com".to_owned(),
                    "name does not exist".to_owned()
                ),
                (
                    Outcome::Failed,
                    "www.example.com".to_owned(),
                    "name resolution failed".to_owned()
                ),
                (
                    Outcome::Allowed,
                    "www.example.com".to_owned(),
                    String::new()
                ),
            ]
        );
    }

    #[tokio::test]
    async fn names_outside_the_policy_are_refused_without_contacting_upstream() {
        let handler = handler(Ok(answer(vec![])));

        let response = handler
            .handle(request(DEV_IP, "example.org.", RecordType::A))
            .await;

        assert_eq!(response, refused());
        assert!(handler.resolver.seen.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn unknown_peers_are_refused() {
        let handler = handler(Ok(answer(vec![])));

        let response = handler
            .handle(request(STRANGER_IP, "www.example.com.", RecordType::A))
            .await;

        assert_eq!(response, refused());
        assert!(handler.resolver.seen.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn the_root_name_is_refused() {
        let handler = handler(Ok(answer(vec![])));

        let response = handler.handle(request(DEV_IP, ".", RecordType::NS)).await;

        assert_eq!(response, refused());
    }

    #[tokio::test]
    async fn answers_with_a_non_public_address_are_refused_entirely() {
        let public = a("www.example.com.", PUBLIC);
        let alias = cname("www.example.com.", "edge.example.com.");
        for poison in [
            a("edge.example.com.", Ipv4Addr::new(10, 0, 0, 1)),
            a("edge.example.com.", Ipv4Addr::new(127, 0, 0, 1)),
            aaaa("edge.example.com.", "fd00::1".parse().unwrap()),
        ] {
            let handler = handler(Ok(answer(vec![
                alias.clone(),
                public.clone(),
                poison.clone(),
            ])));

            let response = handler
                .handle(request(DEV_IP, "www.example.com.", RecordType::A))
                .await;

            assert_eq!(response, refused(), "{poison:?}");
        }
    }

    #[tokio::test]
    async fn answers_with_only_public_addresses_pass_through() {
        let upstream = answer(vec![
            cname("www.example.com.", "edge.example.com."),
            a("edge.example.com.", PUBLIC),
            aaaa(
                "edge.example.com.",
                "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap(),
            ),
        ]);
        let handler = handler(Ok(upstream.clone()));

        let response = handler
            .handle(request(DEV_IP, "www.example.com.", RecordType::A))
            .await;

        assert_eq!(response, upstream);
    }

    #[tokio::test]
    async fn upstream_failure_is_servfail() {
        let handler = handler(Err(Failed));

        let response = handler
            .handle(request(DEV_IP, "www.example.com.", RecordType::A))
            .await;

        assert_eq!(response.rcode, ResponseCode::ServFail);
        assert!(response.answers.is_empty());
    }

    #[tokio::test]
    async fn upstream_rcode_and_authority_pass_through() {
        let upstream = QueryResponse {
            rcode: ResponseCode::NXDomain,
            answers: vec![],
            authority: vec![record(
                "example.com.",
                hickory_proto::rr::RData::SOA(hickory_proto::rr::rdata::SOA::new(
                    Name::from_ascii("ns.example.com.").unwrap(),
                    Name::from_ascii("admin.example.com.").unwrap(),
                    1,
                    60,
                    60,
                    60,
                    60,
                )),
            )],
        };
        let handler = handler(Ok(upstream.clone()));

        let response = handler
            .handle(request(DEV_IP, "nx.example.com.", RecordType::A))
            .await;

        assert_eq!(response, upstream);
    }

    // ---- the names environments have for one another ----

    use crate::access::tests::{HERMES_IP, RESEARCHER_IP, WIDE_IP, WRITER_IP, agents};
    use crate::env_log::Outcome;

    const RESEARCHER: &str = "researcher.env.mondenkind.internal.";
    const LIBRARIAN: &str = "librarian.env.mondenkind.internal.";

    struct Agents {
        handler: PolicyQueryHandler<FakeResolver>,
        log: Arc<EnvLog>,
    }

    /// The handler over the environments of [`agents`], `researcher` being `owner`'s. Its
    /// resolver would answer any name, were it asked.
    fn agents_handler(owner: Option<&str>) -> Agents {
        let book = Arc::new(std::sync::Mutex::new(
            crate::addresses::AddressBook::in_memory("198.18.0.0/16".parse().unwrap()),
        ));
        let log = Arc::new(EnvLog::new());
        let resolver = FakeResolver::new([(
            RecordType::A,
            Ok(answer(vec![a("anything.example.", PUBLIC)])),
        )]);
        Agents {
            handler: PolicyQueryHandler::new(agents(owner), resolver)
                .with_tcp_addresses(book)
                .with_env_log(log.clone()),
            log,
        }
    }

    impl Agents {
        async fn ask(&self, peer: Ipv4Addr, name: &str, query_type: RecordType) -> QueryResponse {
            self.handler.handle(request(peer, name, query_type)).await
        }

        /// What the log has for `environment`: outcome, target and reason, in a fixed order.
        fn logged(&self, environment: &str) -> Vec<(Outcome, String, String)> {
            let id = mondenkind_core::EnvironmentId::new(environment).unwrap();
            let mut entries: Vec<_> = self
                .log
                .entries(&id, None)
                .into_iter()
                .map(|entry| (entry.outcome, entry.target, entry.reason))
                .collect();
            entries.sort();
            entries
        }

        fn upstream_was_asked(&self) -> bool {
            !self.handler.resolver.seen.lock().unwrap().is_empty()
        }
    }

    fn address(response: &QueryResponse) -> Ipv4Addr {
        assert_eq!(response.rcode, ResponseCode::NoError, "{response:?}");
        assert_eq!(response.answers.len(), 1, "{response:?}");
        match &response.answers[0].data {
            RData::A(A(address)) => *address,
            other => panic!("not an address: {other:?}"),
        }
    }

    #[tokio::test]
    async fn an_environments_name_is_answered_to_those_whose_grants_reach_it() {
        let agents = agents_handler(Some("group:research"));

        // From the book, under the name as it was asked for; nothing for any other type.
        let response = agents
            .ask(
                HERMES_IP,
                "Researcher.ENV.Mondenkind.Internal.",
                RecordType::A,
            )
            .await;
        let researcher = address(&response);
        assert_eq!(researcher, Ipv4Addr::new(198, 18, 0, 1));
        assert_eq!(
            response.answers[0].name.to_ascii(),
            "Researcher.ENV.Mondenkind.Internal."
        );
        assert_eq!(response.answers[0].ttl, TCP_ADDRESS_TTL);
        for query_type in [RecordType::AAAA, RecordType::TXT, RecordType::SRV] {
            let response = agents.ask(HERMES_IP, RESEARCHER, query_type).await;
            assert_eq!(response.rcode, ResponseCode::NoError, "{query_type}");
            assert!(response.answers.is_empty(), "{query_type}");
        }

        // An address says what, not who: the same for whoever may ask.
        assert_eq!(
            address(&agents.ask(WRITER_IP, RESEARCHER, RecordType::A).await),
            researcher
        );
        // An access for an owner reaches every environment of theirs; one for an
        // environment, that one.
        assert_eq!(
            address(&agents.ask(HERMES_IP, LIBRARIAN, RecordType::A).await),
            Ipv4Addr::new(198, 18, 0, 2)
        );
        assert_eq!(
            agents.ask(WRITER_IP, LIBRARIAN, RecordType::A).await,
            refused()
        );
        // Being reached lets nothing reach back, and a stranger is nobody.
        assert_eq!(
            agents
                .ask(
                    RESEARCHER_IP,
                    "hermes.env.mondenkind.internal.",
                    RecordType::A
                )
                .await,
            refused()
        );
        assert_eq!(
            agents.ask(STRANGER_IP, RESEARCHER, RecordType::A).await,
            refused()
        );
        // An environment that is not there is not told from one that is not granted.
        assert_eq!(
            agents
                .ask(HERMES_IP, "nobody.env.mondenkind.internal.", RecordType::A)
                .await,
            refused()
        );

        assert!(!agents.upstream_was_asked());
        assert_eq!(
            agents.logged("writer"),
            [
                (
                    Outcome::Refused,
                    "librarian.env.mondenkind.internal".to_owned(),
                    "not granted".to_owned()
                ),
                (
                    Outcome::Allowed,
                    "researcher.env.mondenkind.internal".to_owned(),
                    String::new()
                ),
            ]
        );
        assert_eq!(
            agents.logged("hermes"),
            [
                (
                    Outcome::Refused,
                    "nobody.env.mondenkind.internal".to_owned(),
                    "not granted".to_owned()
                ),
                (
                    Outcome::Allowed,
                    "librarian.env.mondenkind.internal".to_owned(),
                    String::new()
                ),
                (
                    Outcome::Allowed,
                    "researcher.env.mondenkind.internal".to_owned(),
                    String::new()
                ),
            ]
        );
    }

    #[tokio::test]
    async fn no_grant_for_hosts_makes_an_environments_name_a_host() {
        let agents = agents_handler(Some("group:research"));
        // `wide` may resolve every name there is: this one is answered from the book, since
        // its grant for raw TCP covers it as well.
        let response = agents
            .ask(WIDE_IP, "anything.example.", RecordType::A)
            .await;
        assert_eq!(address(&response), Ipv4Addr::new(198, 18, 0, 1));

        // Not the environments' names: an environment's, and whatever else is under the
        // domain, which is nothing.
        for name in [
            RESEARCHER,
            "nobody.env.mondenkind.internal.",
            "env.mondenkind.internal.",
            "a.b.env.mondenkind.internal.",
            "under_score.env.mondenkind.internal.",
        ] {
            for query_type in [RecordType::A, RecordType::AAAA, RecordType::TXT] {
                assert_eq!(
                    agents.ask(WIDE_IP, name, query_type).await,
                    refused(),
                    "{name} {query_type}"
                );
            }
        }
        assert!(!agents.upstream_was_asked());
        let logged = agents.logged("wide");
        assert!(
            logged.contains(&(
                Outcome::Refused,
                "researcher.env.mondenkind.internal".to_owned(),
                "not granted".to_owned()
            )),
            "{logged:?}"
        );
        assert!(
            logged.contains(&(
                Outcome::Refused,
                "a.b.env.mondenkind.internal".to_owned(),
                "no environment's name".to_owned()
            )),
            "{logged:?}"
        );
        // Nor does an access to environments make a name under the domain anything else.
        assert_eq!(
            agents
                .ask(
                    HERMES_IP,
                    "x.researcher.env.mondenkind.internal.",
                    RecordType::A
                )
                .await,
            refused()
        );
    }

    #[tokio::test]
    async fn a_name_whose_environment_is_gone_or_someone_elses_is_refused_and_said_so() {
        for owner in [None, Some("group:writers")] {
            let agents = agents_handler(owner);
            // `writer`'s access names it: told that it is not there. `hermes`'s is for an
            // owner, whose environment this is not: told no more than "not granted".
            for peer in [WRITER_IP, HERMES_IP] {
                assert_eq!(
                    agents.ask(peer, RESEARCHER, RecordType::A).await,
                    refused(),
                    "{owner:?}"
                );
            }
            assert_eq!(
                agents.logged("writer"),
                [(
                    Outcome::Failed,
                    "researcher.env.mondenkind.internal".to_owned(),
                    "the environment is not there now".to_owned()
                )],
                "{owner:?}"
            );
            assert_eq!(
                agents.logged("hermes"),
                [(
                    Outcome::Refused,
                    "researcher.env.mondenkind.internal".to_owned(),
                    "not granted".to_owned()
                )],
                "{owner:?}"
            );
            assert!(!agents.upstream_was_asked());
        }
    }

    #[tokio::test]
    async fn the_environments_domain_is_the_one_configured() {
        let Agents { handler, .. } = agents_handler(Some("group:research"));
        let handler = handler.with_environment_names(
            crate::environment_names::EnvironmentNames::new("agents.example").unwrap(),
        );
        let response = handler
            .handle(request(
                HERMES_IP,
                "researcher.agents.example.",
                RecordType::A,
            ))
            .await;
        assert_eq!(address(&response), Ipv4Addr::new(198, 18, 0, 1));
        // The default domain is then names like any other: no grant of `hermes` covers one.
        assert_eq!(
            handler
                .handle(request(HERMES_IP, RESEARCHER, RecordType::A))
                .await,
            refused()
        );
        assert!(handler.resolver.seen.lock().unwrap().is_empty());
    }
}
