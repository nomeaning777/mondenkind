//! DNS access control: answers only the names the policy allows an environment to reach.

use std::sync::Arc;

use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{RData, Record, RecordType};
use mondenkind_core::DomainName;
use mondenkind_dns::{QueryHandler, QueryRequest, QueryResponse, Resolver, ResponseCode};
use tracing::{debug, info, warn};

use crate::access::{Access, AccessDenied, SharedPolicy, authorize, tcp_covers};
use crate::addresses::{self, SharedAddressBook};
use crate::env_log::{EnvLog, Event, Subject, What};
use crate::private_names::PrivateNames;
use crate::resolve::find_non_public_address;
use crate::state::read;

/// How long an answer from the address book may be cached. The mapping never changes, so
/// this only bounds how long a client keeps asking the wrong thing after a change of range.
const TCP_ADDRESS_TTL: u32 = 300;

/// A [`QueryHandler`] that consults the policy before forwarding a query upstream.
///
/// Queries are refused with `REFUSED` when the client is not a known environment, the name is not
/// well-formed, no grant covers the name, or the upstream answer contains an address that is not
/// public. The last rule keeps an environment from ever learning an address inside the private
/// network, whichever name points at it.
pub struct PolicyQueryHandler<R> {
    policy: SharedPolicy,
    resolver: R,
    /// Names granted over raw TCP are answered from here, not from upstream: raw TCP carries
    /// no name, so the address has to.
    tcp_addresses: Option<SharedAddressBook>,
    /// Names that live on the tailnet, whose real addresses are private and stay with
    /// ProxyBox: answered from the address book too.
    private_names: Option<Arc<PrivateNames>>,
    /// Where what became of the environments' lookups is noted, for them to read.
    env_log: Arc<EnvLog>,
}

impl<R: Resolver> PolicyQueryHandler<R> {
    pub fn new(policy: SharedPolicy, resolver: R) -> Self {
        Self {
            policy,
            resolver,
            tcp_addresses: None,
            private_names: None,
            env_log: Arc::new(EnvLog::new()),
        }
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
}

impl<R: Resolver> QueryHandler for PolicyQueryHandler<R> {
    async fn handle(&self, request: QueryRequest) -> QueryResponse {
        let Ok(access) = self.authorize(&request) else {
            return refused();
        };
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

    use super::*;
    use crate::access::tests::{DEV_IP, STRANGER_IP, policy};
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
    async fn names_resolved_over_the_tailnet_are_answered_from_the_book() {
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
                },
                Some("tskey-test".into()),
            )
            .await
            .unwrap();
        let split = Arc::new(crate::private_names::PrivateNames::new(node));
        let book = Arc::new(std::sync::Mutex::new(
            crate::addresses::AddressBook::in_memory("198.18.0.0/16".parse().unwrap()),
        ));
        let handler = handler(Ok(answer(vec![a("www.example.com.", PUBLIC)])))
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
}
