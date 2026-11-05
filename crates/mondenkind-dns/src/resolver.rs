//! [`Resolver`] implementation based on `hickory-resolver`.

use hickory_proto::rr::DNSClass;
use hickory_resolver::TokioResolver;
use hickory_resolver::config::{NameServerConfig, ResolveHosts, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::{DnsError, NetError, NoRecords};

use crate::{Query, QueryResponse, Resolver, ResponseCode};

/// Forwards queries to upstream name servers using `hickory-resolver`.
///
/// Responses are cached by the wrapped resolver. Negative responses do not include the CNAME chain
/// that led to them, because `hickory-resolver` does not keep it.
#[derive(Clone)]
pub struct HickoryResolver {
    inner: TokioResolver,
}

impl HickoryResolver {
    /// Wraps an already configured resolver.
    pub fn new(inner: TokioResolver) -> Self {
        Self { inner }
    }

    /// Creates a resolver that consults only `name_servers`, ignoring the hosts file of this
    /// machine.
    pub fn from_name_servers(name_servers: Vec<NameServerConfig>) -> Result<Self, NetError> {
        let config = ResolverConfig::from_name_servers(name_servers);
        let mut builder =
            TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
        builder.options_mut().use_hosts_file = ResolveHosts::Never;
        Ok(Self::new(builder.build()?))
    }
}

impl Resolver for HickoryResolver {
    type Error = NetError;

    async fn resolve(&self, query: &Query) -> Result<QueryResponse, NetError> {
        // `TokioResolver::lookup` always queries the IN class.
        if query.query_class != DNSClass::IN {
            return Ok(QueryResponse {
                rcode: ResponseCode::NotImp,
                ..Default::default()
            });
        }

        // A relative name would be expanded with search domains, resolving a name other than the
        // one the caller asked about.
        let mut name = query.name.clone();
        name.set_fqdn(true);

        match self.inner.lookup(name, query.query_type).await {
            Ok(lookup) => Ok(QueryResponse {
                rcode: lookup.message().metadata.response_code,
                answers: lookup.answers().to_vec(),
                authority: lookup.authorities().to_vec(),
            }),
            Err(NetError::Dns(DnsError::NoRecordsFound(no_records))) => {
                Ok(negative_response(no_records))
            }
            Err(error) => Err(error),
        }
    }
}

fn negative_response(no_records: NoRecords) -> QueryResponse {
    let authority = match (no_records.authorities, no_records.soa) {
        (Some(authorities), _) => authorities.to_vec(),
        (None, Some(soa)) => vec![soa.into_record_of_rdata()],
        (None, None) => Vec::new(),
    };
    QueryResponse {
        rcode: no_records.response_code,
        answers: Vec::new(),
        authority,
    }
}
