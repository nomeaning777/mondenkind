//! Name resolution on behalf of environments, with the same safeguards as the DNS server.

use std::net::IpAddr;

use hickory_proto::op::Query;
use hickory_proto::rr::{Name, RecordType};
use mondenkind_core::DomainName;
use mondenkind_dns::{QueryResponse, Resolver, ResponseCode};

use crate::is_public_address;

/// A record in an upstream answer that an environment must not see.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NonPublicAddress {
    pub name: Name,
    pub address: IpAddr,
}

/// The first answer record whose address is not public, if any.
pub fn find_non_public_address(response: &QueryResponse) -> Option<NonPublicAddress> {
    response.answers.iter().find_map(|record| {
        let address = record.data.ip_addr()?;
        (!is_public_address(address)).then(|| NonPublicAddress {
            name: record.name.clone(),
            address,
        })
    })
}

#[derive(Debug, thiserror::Error)]
pub enum ResolveError {
    #[error("upstream resolution failed: {0}")]
    Upstream(#[source] Box<dyn std::error::Error + Send + Sync>),
    #[error("upstream answered {rcode} for {name}")]
    Negative {
        name: DomainName,
        rcode: ResponseCode,
    },
    #[error("answer for {name} contains the non-public address {address}")]
    NonPublic { name: Name, address: IpAddr },
    #[error("{name} has no address")]
    NoAddress { name: DomainName },
}

/// Resolves `name` to its public addresses, IPv4 and IPv6, in the order upstream returned them.
///
/// Fails if any answer contains a non-public address, as the DNS server would refuse it.
pub async fn resolve_public<R: Resolver>(
    resolver: &R,
    name: &DomainName,
) -> Result<Vec<IpAddr>, ResolveError> {
    resolve(resolver, name, true).await
}

async fn resolve<R: Resolver>(
    resolver: &R,
    name: &DomainName,
    public_only: bool,
) -> Result<Vec<IpAddr>, ResolveError> {
    // Fully qualified, so that no resolver applies search domains to it.
    let mut owner =
        Name::from_ascii(name.as_str()).map_err(|e| ResolveError::Upstream(Box::new(e)))?;
    owner.set_fqdn(true);
    let mut addresses = Vec::new();
    for record_type in [RecordType::A, RecordType::AAAA] {
        let response = resolver
            .resolve(&Query::query(owner.clone(), record_type))
            .await
            .map_err(|e| ResolveError::Upstream(Box::new(e)))?;
        if public_only && let Some(bad) = find_non_public_address(&response) {
            return Err(ResolveError::NonPublic {
                name: bad.name,
                address: bad.address,
            });
        }
        if response.rcode != ResponseCode::NoError {
            return Err(ResolveError::Negative {
                name: name.clone(),
                rcode: response.rcode,
            });
        }
        addresses.extend(response.answers.iter().filter_map(|r| r.data.ip_addr()));
    }
    if addresses.is_empty() {
        return Err(ResolveError::NoAddress { name: name.clone() });
    }
    Ok(addresses)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::HashMap;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::Mutex;

    use hickory_proto::rr::RData;
    use hickory_proto::rr::rdata::{A, AAAA, CNAME};
    use mondenkind_dns::Record;

    use super::*;

    #[derive(Clone, Debug, thiserror::Error)]
    #[error("upstream failed")]
    pub(crate) struct Failed;

    /// Upstream stand-in answering per record type, recording the queries it receives.
    pub(crate) struct FakeResolver {
        pub(crate) answers: HashMap<RecordType, Result<QueryResponse, Failed>>,
        pub(crate) seen: Mutex<Vec<Query>>,
    }

    impl FakeResolver {
        pub(crate) fn new(
            answers: impl IntoIterator<Item = (RecordType, Result<QueryResponse, Failed>)>,
        ) -> Self {
            Self {
                answers: answers.into_iter().collect(),
                seen: Mutex::new(Vec::new()),
            }
        }
    }

    impl Resolver for FakeResolver {
        type Error = Failed;

        async fn resolve(&self, query: &Query) -> Result<QueryResponse, Failed> {
            self.seen.lock().unwrap().push(query.clone());
            self.answers
                .get(&query.query_type)
                .cloned()
                .unwrap_or_else(|| Ok(QueryResponse::default()))
        }
    }

    pub(crate) fn record(name: &str, data: RData) -> Record {
        Record::from_rdata(Name::from_ascii(name).unwrap(), 60, data)
    }

    pub(crate) fn a(name: &str, ip: Ipv4Addr) -> Record {
        record(name, RData::A(A(ip)))
    }

    pub(crate) fn aaaa(name: &str, ip: Ipv6Addr) -> Record {
        record(name, RData::AAAA(AAAA(ip)))
    }

    pub(crate) fn cname(name: &str, target: &str) -> Record {
        record(name, RData::CNAME(CNAME(Name::from_ascii(target).unwrap())))
    }

    pub(crate) fn answer(records: Vec<Record>) -> QueryResponse {
        QueryResponse {
            answers: records,
            ..Default::default()
        }
    }

    fn name(value: &str) -> DomainName {
        DomainName::parse(value).unwrap()
    }

    const PUBLIC_V4: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);
    const PUBLIC_V6: Ipv6Addr =
        Ipv6Addr::new(0x2606, 0x2800, 0x220, 1, 0x248, 0x1893, 0x25c8, 0x1946);

    #[tokio::test]
    async fn collects_v4_then_v6_addresses() {
        let resolver = FakeResolver::new([
            (
                RecordType::A,
                Ok(answer(vec![
                    cname("www.example.com.", "edge.example.com."),
                    a("edge.example.com.", PUBLIC_V4),
                ])),
            ),
            (
                RecordType::AAAA,
                Ok(answer(vec![aaaa("edge.example.com.", PUBLIC_V6)])),
            ),
        ]);

        let addresses = resolve_public(&resolver, &name("www.example.com"))
            .await
            .unwrap();

        assert_eq!(
            addresses,
            vec![IpAddr::from(PUBLIC_V4), IpAddr::from(PUBLIC_V6)]
        );
        let seen = resolver.seen.lock().unwrap();
        assert_eq!(seen.len(), 2);
        assert!(
            seen.iter()
                .all(|q| q.name == Name::from_ascii("www.example.com.").unwrap())
        );
    }

    #[tokio::test]
    async fn one_family_is_enough() {
        let resolver = FakeResolver::new([(
            RecordType::A,
            Ok(answer(vec![a("x.example.com.", PUBLIC_V4)])),
        )]);
        let addresses = resolve_public(&resolver, &name("x.example.com"))
            .await
            .unwrap();
        assert_eq!(addresses, vec![IpAddr::from(PUBLIC_V4)]);
    }

    #[tokio::test]
    async fn a_non_public_address_in_either_family_fails() {
        let resolver = FakeResolver::new([
            (
                RecordType::A,
                Ok(answer(vec![a("x.example.com.", PUBLIC_V4)])),
            ),
            (
                RecordType::AAAA,
                Ok(answer(vec![aaaa(
                    "x.example.com.",
                    "fd00::1".parse().unwrap(),
                )])),
            ),
        ]);
        let error = resolve_public(&resolver, &name("x.example.com"))
            .await
            .unwrap_err();
        assert!(
            matches!(error, ResolveError::NonPublic { address, .. } if address == IpAddr::from([0xfd00, 0, 0, 0, 0, 0, 0, 1])),
            "{error}"
        );
    }

    #[tokio::test]
    async fn negative_answers_and_empty_answers_fail() {
        let resolver = FakeResolver::new([(
            RecordType::A,
            Ok(QueryResponse {
                rcode: ResponseCode::NXDomain,
                ..Default::default()
            }),
        )]);
        let error = resolve_public(&resolver, &name("nx.example.com"))
            .await
            .unwrap_err();
        assert!(
            matches!(
                error,
                ResolveError::Negative {
                    rcode: ResponseCode::NXDomain,
                    ..
                }
            ),
            "{error}"
        );

        let resolver = FakeResolver::new([]);
        let error = resolve_public(&resolver, &name("empty.example.com"))
            .await
            .unwrap_err();
        assert!(matches!(error, ResolveError::NoAddress { .. }), "{error}");
    }

    #[tokio::test]
    async fn upstream_failure_is_reported() {
        let resolver = FakeResolver::new([(RecordType::A, Err(Failed))]);
        let error = resolve_public(&resolver, &name("x.example.com"))
            .await
            .unwrap_err();
        assert!(matches!(error, ResolveError::Upstream(_)), "{error}");
    }
}
