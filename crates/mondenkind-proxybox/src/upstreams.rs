//! Hosts on private networks that environments reach under names of ProxyBox's own
//! (`[upstreams.<name>]`, `docs/upstreams.md`): the API server of the Kubernetes cluster
//! ProxyBox runs in, say, whose address is private and whose certificate a private authority
//! signed.
//!
//! What an environment learns of such a host is its name and the address the DNS answers it
//! with, from `[tcp] addresses`. Its connections to the name are looked into, always, with
//! ProxyBox's certificates, and ProxyBox speaks to the host from its own connections: to
//! the address the configuration says, which no answer of a resolver can change, with TLS
//! verified by the host's own certificates and no others. Those certificates verify no other
//! host, and the system's do not verify this one. Any other private address stays out of
//! reach as before.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use mondenkind_core::DomainName;
use mondenkind_http::{OriginTls, Route};
use rustls::pki_types::ServerName;

use crate::config::{IN_CLUSTER_CA_FILE, IN_CLUSTER_SERVER_NAME, UpstreamConfig};

/// What the routes of upstreams are called: this, and the section's name.
const ROUTE: &str = "upstream ";

/// One declared host.
pub struct Upstream {
    /// The section's name: `kubernetes` of `[upstreams.kubernetes]`.
    pub key: String,
    /// The name environments reach it as.
    pub name: DomainName,
    /// Where ProxyBox connects to it.
    pub address: SocketAddr,
    /// How its certificate is verified: with its own authority's, for its server name.
    pub tls: OriginTls,
    /// Whether requests to switch protocols are relayed (`upgrade = true`).
    pub upgrade: bool,
}

impl Upstream {
    /// The route of the connections to it, apart from every other host's.
    pub fn route(&self) -> Route {
        Route::named(format!("{ROUTE}{}", self.key))
    }
}

impl std::fmt::Debug for Upstream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Upstream")
            .field("key", &self.key)
            .field("name", &self.name)
            .field("address", &self.address)
            .field("server_name", &self.tls.server_name)
            .field("upgrade", &self.upgrade)
            .finish_non_exhaustive()
    }
}

/// The declared hosts, by name and by the section's name.
#[derive(Debug, Default)]
pub struct Upstreams {
    by_name: BTreeMap<DomainName, Arc<Upstream>>,
}

/// Why an upstream could not be made ready.
#[derive(Debug, thiserror::Error)]
pub enum UpstreamError {
    #[error("[upstreams.{key}]: name {name:?}: {source}")]
    Name {
        key: String,
        name: String,
        #[source]
        source: mondenkind_core::DomainError,
    },
    #[error("[upstreams.{key}]: in_cluster: {variable} is not set, so ProxyBox is not in a pod")]
    NotInCluster { key: String, variable: &'static str },
    #[error("[upstreams.{key}]: in_cluster: {variable} {value:?} is not {what}")]
    InCluster {
        key: String,
        variable: &'static str,
        value: String,
        what: &'static str,
    },
    #[error("[upstreams.{key}]: where the host is, is not said")]
    NoAddress { key: String },
    #[error("[upstreams.{key}]: ca_file {path}: {source}")]
    CaFile {
        key: String,
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("[upstreams.{key}]: ca_file {path}: {source}")]
    Certificates {
        key: String,
        path: PathBuf,
        #[source]
        source: mondenkind_http::TrustError,
    },
    #[error(
        "[upstreams.{key}]: server_name {server_name:?} is neither a domain name nor an address"
    )]
    ServerName { key: String, server_name: String },
}

impl Upstreams {
    /// No host declared.
    pub fn none() -> Self {
        Self::default()
    }

    /// The hosts `configs` declare, their certificates read and, for `in_cluster`, where the
    /// pod's variables (`env`) say the API server is. The sections are taken as checked
    /// ([`crate::config::Config::check_upstreams`]).
    pub fn load(
        configs: &BTreeMap<String, UpstreamConfig>,
        env: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, UpstreamError> {
        let mut by_name = BTreeMap::new();
        for (key, config) in configs {
            let upstream = Arc::new(load_one(key, config, &env)?);
            by_name.insert(upstream.name.clone(), upstream);
        }
        Ok(Self { by_name })
    }

    /// The upstream `name` stands for, if it is one's.
    pub fn get(&self, name: &DomainName) -> Option<&Arc<Upstream>> {
        self.by_name.get(name)
    }

    /// The upstream `route` leads to, if it is one's.
    pub fn of_route(&self, route: &Route) -> Option<&Arc<Upstream>> {
        let key = route.name()?.strip_prefix(ROUTE)?;
        self.by_name.values().find(|upstream| upstream.key == key)
    }

    /// Every one, by name.
    pub fn iter(&self) -> impl Iterator<Item = &Arc<Upstream>> {
        self.by_name.values()
    }

    pub fn is_empty(&self) -> bool {
        self.by_name.is_empty()
    }
}

fn load_one(
    key: &str,
    config: &UpstreamConfig,
    env: &impl Fn(&str) -> Option<String>,
) -> Result<Upstream, UpstreamError> {
    let name = DomainName::parse(&config.name).map_err(|source| UpstreamError::Name {
        key: key.to_owned(),
        name: config.name.clone(),
        source,
    })?;
    let address = match (config.address, config.in_cluster) {
        (Some(address), _) => address,
        (None, true) => in_cluster_address(key, env)?,
        (None, false) => {
            return Err(UpstreamError::NoAddress {
                key: key.to_owned(),
            });
        }
    };
    let ca_file = match (&config.ca_file, config.in_cluster) {
        (Some(path), _) => path.clone(),
        (None, true) => PathBuf::from(IN_CLUSTER_CA_FILE),
        // The check asks for one with an address.
        (None, false) => {
            return Err(UpstreamError::NoAddress {
                key: key.to_owned(),
            });
        }
    };
    let server_name = match (&config.server_name, config.in_cluster) {
        (Some(server_name), _) => server_name.clone(),
        (None, true) => IN_CLUSTER_SERVER_NAME.to_owned(),
        (None, false) => name.to_string(),
    };
    let server_name =
        ServerName::try_from(server_name.clone()).map_err(|_| UpstreamError::ServerName {
            key: key.to_owned(),
            server_name,
        })?;
    let upgrade = config.upgrade;
    let config = trusting(key, &ca_file)?;
    Ok(Upstream {
        key: key.to_owned(),
        name,
        address,
        tls: OriginTls {
            config,
            server_name,
        },
        upgrade,
    })
}

/// Where the pod's variables say the cluster's API server is.
fn in_cluster_address(
    key: &str,
    env: &impl Fn(&str) -> Option<String>,
) -> Result<SocketAddr, UpstreamError> {
    let variable = |variable: &'static str| {
        env(variable).ok_or_else(|| UpstreamError::NotInCluster {
            key: key.to_owned(),
            variable,
        })
    };
    let host = variable("KUBERNETES_SERVICE_HOST")?;
    let port = variable("KUBERNETES_SERVICE_PORT")?;
    let ip: IpAddr = host.parse().map_err(|_| UpstreamError::InCluster {
        key: key.to_owned(),
        variable: "KUBERNETES_SERVICE_HOST",
        value: host.clone(),
        what: "an address",
    })?;
    let port: u16 =
        port.parse()
            .ok()
            .filter(|port| *port != 0)
            .ok_or_else(|| UpstreamError::InCluster {
                key: key.to_owned(),
                variable: "KUBERNETES_SERVICE_PORT",
                value: port.clone(),
                what: "a port",
            })?;
    Ok(SocketAddr::new(ip, port))
}

/// A client configuration that trusts the certificates in `path` and nothing else.
fn trusting(key: &str, path: &Path) -> Result<Arc<rustls::ClientConfig>, UpstreamError> {
    let pem = std::fs::read(path).map_err(|source| UpstreamError::CaFile {
        key: key.to_owned(),
        path: path.to_owned(),
        source,
    })?;
    mondenkind_http::tls_config_trusting(&pem).map_err(|source| UpstreamError::Certificates {
        key: key.to_owned(),
        path: path.to_owned(),
        source,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A file with the certificate of a fresh authority in it, and the authority.
    pub(crate) fn authority_file() -> (Arc<mondenkind_tls::Authority>, PathBuf) {
        let authority = Arc::new(mondenkind_tls::Authority::ephemeral().unwrap());
        let dir =
            std::env::temp_dir().join(format!("mondenkind-upstream-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ca.crt");
        std::fs::write(&path, authority.certificate_pem()).unwrap();
        (authority, path)
    }

    fn config(text: &str) -> BTreeMap<String, UpstreamConfig> {
        crate::config::Config::parse(text).unwrap().upstreams
    }

    #[test]
    fn an_upstream_is_where_its_section_says_and_known_by_its_certificates() {
        let (_, ca) = authority_file();
        let upstreams = Upstreams::load(
            &config(&format!(
                "[upstreams.kubernetes]\nname = \"Kubernetes.mondenkind.internal\"\naddress = \"10.43.0.1:6443\"\nca_file = {ca:?}\nserver_name = \"kubernetes.default.svc\"\n\n\
                 [upstreams.grafana]\nname = \"grafana.internal.example\"\naddress = \"[fd00::5]:443\"\nca_file = {ca:?}\n"
            )),
            |_| None,
        )
        .unwrap();
        let name = |s: &str| DomainName::parse(s).unwrap();
        let kubernetes = upstreams
            .get(&name("kubernetes.mondenkind.internal"))
            .unwrap();
        assert_eq!(kubernetes.key, "kubernetes");
        assert_eq!(kubernetes.address, "10.43.0.1:6443".parse().unwrap());
        assert_eq!(
            kubernetes.tls.server_name,
            ServerName::try_from("kubernetes.default.svc").unwrap()
        );
        assert_eq!(
            kubernetes.tls.config.alpn_protocols,
            [b"h2".to_vec(), b"http/1.1".to_vec()]
        );
        // Without server_name, the certificate is for the name.
        let grafana = upstreams.get(&name("grafana.internal.example")).unwrap();
        assert_eq!(
            grafana.tls.server_name,
            ServerName::try_from("grafana.internal.example").unwrap()
        );
        // Found by route too, and only by its own.
        assert_eq!(
            upstreams.of_route(&kubernetes.route()).unwrap().key,
            "kubernetes"
        );
        assert!(upstreams.of_route(&Route::default()).is_none());
        assert!(
            upstreams
                .of_route(&Route::named("upstream nothing"))
                .is_none()
        );
        assert!(upstreams.get(&name("other.internal.example")).is_none());
    }

    #[test]
    fn in_cluster_is_the_pods_api_server() {
        let (_, ca) = authority_file();
        let pod = |variable: &str| match variable {
            "KUBERNETES_SERVICE_HOST" => Some("10.43.0.1".to_owned()),
            "KUBERNETES_SERVICE_PORT" => Some("443".to_owned()),
            _ => None,
        };
        // The service account's ca.crt is not there in a test; one of its own stands in.
        let upstreams = Upstreams::load(
            &config(&format!(
                "[upstreams.kubernetes]\nname = \"kubernetes.mondenkind.internal\"\nin_cluster = true\nca_file = {ca:?}\n"
            )),
            pod,
        )
        .unwrap();
        let kubernetes = upstreams.iter().next().unwrap();
        assert_eq!(kubernetes.address, "10.43.0.1:443".parse().unwrap());
        assert_eq!(
            kubernetes.tls.server_name,
            ServerName::try_from(IN_CLUSTER_SERVER_NAME).unwrap()
        );

        // Outside a pod, or with variables that say nothing usable, it is refused.
        let in_cluster = config(&format!(
            "[upstreams.kubernetes]\nname = \"kubernetes.mondenkind.internal\"\nin_cluster = true\nca_file = {ca:?}\n"
        ));
        let error = Upstreams::load(&in_cluster, |_| None).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("KUBERNETES_SERVICE_HOST is not set"),
            "{error}"
        );
        let error = Upstreams::load(&in_cluster, |variable| match variable {
            "KUBERNETES_SERVICE_HOST" => Some("kubernetes.default".to_owned()),
            _ => Some("443".to_owned()),
        })
        .unwrap_err();
        assert!(error.to_string().contains("is not an address"), "{error}");
        // Without ca_file, the service account's, which is not there outside a pod.
        let error = Upstreams::load(
            &config(
                "[upstreams.kubernetes]\nname = \"kubernetes.mondenkind.internal\"\nin_cluster = true\n",
            ),
            pod,
        )
        .unwrap_err();
        assert!(error.to_string().contains(IN_CLUSTER_CA_FILE), "{error}");
    }

    #[test]
    fn certificates_to_trust_have_to_be_certificates() {
        let dir =
            std::env::temp_dir().join(format!("mondenkind-upstream-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ca.crt");
        std::fs::write(&path, "no certificate here").unwrap();
        let error = Upstreams::load(
            &config(&format!(
                "[upstreams.kubernetes]\nname = \"kubernetes.mondenkind.internal\"\naddress = \"10.43.0.1:443\"\nca_file = {path:?}\n"
            )),
            |_| None,
        )
        .unwrap_err();
        assert!(error.to_string().contains("no certificate"), "{error}");
    }
}
