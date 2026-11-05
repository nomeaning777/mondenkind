//! DNS access control: answers only the names the policy allows an environment to reach.

use std::sync::{Arc, RwLock};

use hickory_proto::rr::Record;
use jiff::Timestamp;
use mondenkind_core::{Decision, DenyReason, DomainName, Policy};
use mondenkind_dns::{QueryHandler, QueryRequest, QueryResponse, Resolver, ResponseCode};
use tracing::{debug, info, warn};

use crate::is_public_address;

/// Shared, updatable policy. Approvals change it while the components keep reading it.
pub type SharedPolicy = Arc<RwLock<Policy>>;

/// A [`QueryHandler`] that consults the [`Policy`] before forwarding a query upstream.
///
/// Queries are refused with `REFUSED` when the client is not a known environment, the name is not
/// well-formed, no grant covers the name, or the upstream answer contains an address that is not
/// public. The last rule keeps an environment from ever learning an address inside the private
/// network, whichever name points at it.
pub struct PolicyQueryHandler<R> {
    policy: SharedPolicy,
    resolver: R,
}

impl<R: Resolver> PolicyQueryHandler<R> {
    pub fn new(policy: SharedPolicy, resolver: R) -> Self {
        Self { policy, resolver }
    }

    /// Decides whether `request` may be answered. Returns the environment name for logging.
    fn authorize(&self, request: &QueryRequest) -> Result<String, ResponseCode> {
        let peer = request.peer;
        let query = &request.query;

        let name = match DomainName::parse(&query.name.to_ascii()) {
            Ok(name) => name,
            Err(error) => {
                info!(%peer, name = %query.name, %error, "refused: malformed name");
                return Err(ResponseCode::Refused);
            }
        };

        let policy = self
            .policy
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(environment) = policy.identify(peer.ip()) else {
            warn!(%peer, %name, "refused: unknown environment");
            return Err(ResponseCode::Refused);
        };
        let environment_id = environment.id.to_string();

        match policy.check_domain(&environment.id, &name, Timestamp::now()) {
            Decision::Allow(grant) => {
                debug!(
                    environment = %environment_id,
                    %peer,
                    %name,
                    query_type = %query.query_type,
                    provenance = ?grant.provenance,
                    "allowed"
                );
                Ok(environment_id)
            }
            Decision::Deny(reason) => {
                let reason = match reason {
                    DenyReason::UnknownEnvironment => "unknown environment",
                    DenyReason::NoMatchingGrant => "no matching grant",
                };
                info!(
                    environment = %environment_id,
                    %peer,
                    %name,
                    query_type = %query.query_type,
                    "refused: {reason}"
                );
                Err(ResponseCode::Refused)
            }
        }
    }
}

impl<R: Resolver> QueryHandler for PolicyQueryHandler<R> {
    async fn handle(&self, request: QueryRequest) -> QueryResponse {
        let environment = match self.authorize(&request) {
            Ok(environment) => environment,
            Err(rcode) => {
                return QueryResponse {
                    rcode,
                    ..Default::default()
                };
            }
        };

        match self.resolver.resolve(&request.query).await {
            Ok(response) => match find_non_public_address(&response) {
                None => response,
                Some(record) => {
                    warn!(
                        %environment,
                        name = %record.name,
                        address = ?record.data.ip_addr(),
                        "refused: answer contains a non-public address"
                    );
                    QueryResponse {
                        rcode: ResponseCode::Refused,
                        ..Default::default()
                    }
                }
            },
            Err(error) => {
                warn!(%environment, name = %request.query.name, %error, "upstream resolution failed");
                QueryResponse {
                    rcode: ResponseCode::ServFail,
                    ..Default::default()
                }
            }
        }
    }
}

/// The first answer record whose address is not public, if any.
fn find_non_public_address(response: &QueryResponse) -> Option<&Record> {
    response.answers.iter().find(|record| {
        record
            .data
            .ip_addr()
            .is_some_and(|address| !is_public_address(address))
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Mutex;

    use hickory_proto::op::Query;
    use hickory_proto::rr::rdata::{A, AAAA, CNAME};
    use hickory_proto::rr::{Name, RData, RecordType};
    use mondenkind_core::{
        DomainMatcher, EnvironmentId, IsolatedEnvironment, Permission, PermissionSet,
        PermissionSetId, Principal, UserId,
    };
    use mondenkind_dns::Transport;

    use super::*;

    #[derive(Clone, Debug, thiserror::Error)]
    #[error("upstream failed")]
    struct Failed;

    /// Upstream stand-in that records queries and returns a fixed result.
    struct FakeResolver {
        result: Result<QueryResponse, Failed>,
        seen: Mutex<Vec<Query>>,
    }

    impl Resolver for FakeResolver {
        type Error = Failed;

        async fn resolve(&self, query: &Query) -> Result<QueryResponse, Failed> {
            self.seen.lock().unwrap().push(query.clone());
            self.result.clone()
        }
    }

    const DEV_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 5);
    const STRANGER_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 6);

    /// Environment `dev` at 10.0.0.5 owned by alice, who may reach `*.example.com`.
    fn policy() -> SharedPolicy {
        let alice = Principal::User(UserId::new("alice").unwrap());
        let set = PermissionSet::new(
            PermissionSetId::new("web").unwrap(),
            vec![Permission::Domain(DomainMatcher::Suffix(
                DomainName::parse("example.com").unwrap(),
            ))],
        );
        let mut dev = IsolatedEnvironment::new(EnvironmentId::new("dev").unwrap(), alice.clone());
        dev.addresses
            .insert(format!("{DEV_IP}/32").parse().unwrap());
        let policy = Policy::new(
            vec![set],
            BTreeMap::from([(alice, vec![PermissionSetId::new("web").unwrap()])]),
            vec![dev],
        )
        .unwrap();
        Arc::new(RwLock::new(policy))
    }

    fn handler(result: Result<QueryResponse, Failed>) -> PolicyQueryHandler<FakeResolver> {
        PolicyQueryHandler::new(
            policy(),
            FakeResolver {
                result,
                seen: Mutex::new(Vec::new()),
            },
        )
    }

    fn request(peer: Ipv4Addr, name: &str, query_type: RecordType) -> QueryRequest {
        QueryRequest {
            query: Query::query(Name::from_ascii(name).unwrap(), query_type),
            peer: SocketAddr::from((peer, 40000)),
            transport: Transport::Udp,
        }
    }

    fn record(name: &str, data: RData) -> Record {
        Record::from_rdata(Name::from_ascii(name).unwrap(), 60, data)
    }

    fn a(name: &str, ip: Ipv4Addr) -> Record {
        record(name, RData::A(A(ip)))
    }

    fn answer(records: Vec<Record>) -> QueryResponse {
        QueryResponse {
            answers: records,
            ..Default::default()
        }
    }

    fn refused() -> QueryResponse {
        QueryResponse {
            rcode: ResponseCode::Refused,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn allowed_names_are_forwarded_and_answered() {
        let upstream = answer(vec![a("www.example.com.", Ipv4Addr::new(93, 184, 216, 34))]);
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
        let public = a("www.example.com.", Ipv4Addr::new(93, 184, 216, 34));
        let cname = record(
            "www.example.com.",
            RData::CNAME(CNAME(Name::from_ascii("edge.example.com.").unwrap())),
        );
        for poison in [
            a("edge.example.com.", Ipv4Addr::new(10, 0, 0, 1)),
            a("edge.example.com.", Ipv4Addr::new(127, 0, 0, 1)),
            record(
                "edge.example.com.",
                RData::AAAA(AAAA("fd00::1".parse().unwrap())),
            ),
        ] {
            let handler = handler(Ok(answer(vec![
                cname.clone(),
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
            record(
                "www.example.com.",
                RData::CNAME(CNAME(Name::from_ascii("edge.example.com.").unwrap())),
            ),
            a("edge.example.com.", Ipv4Addr::new(93, 184, 216, 34)),
            record(
                "edge.example.com.",
                RData::AAAA(AAAA("2606:2800:220:1:248:1893:25c8:1946".parse().unwrap())),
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
                RData::SOA(hickory_proto::rr::rdata::SOA::new(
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
