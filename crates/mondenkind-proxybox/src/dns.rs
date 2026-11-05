//! DNS access control: answers only the names the policy allows an environment to reach.

use mondenkind_dns::{QueryHandler, QueryRequest, QueryResponse, Resolver, ResponseCode};
use tracing::{debug, info, warn};

use crate::access::{Access, AccessDenied, SharedPolicy, authorize};
use crate::resolve::find_non_public_address;

/// A [`QueryHandler`] that consults the policy before forwarding a query upstream.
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
            }
        }
        result
    }
}

impl<R: Resolver> QueryHandler for PolicyQueryHandler<R> {
    async fn handle(&self, request: QueryRequest) -> QueryResponse {
        let Ok(access) = self.authorize(&request) else {
            return refused();
        };
        let environment = &access.environment;

        match self.resolver.resolve(&request.query).await {
            Ok(response) => match find_non_public_address(&response) {
                None => response,
                Some(bad) => {
                    warn!(
                        %environment,
                        name = %bad.name,
                        address = %bad.address,
                        "refused: answer contains a non-public address"
                    );
                    refused()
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
