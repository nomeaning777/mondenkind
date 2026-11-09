//! Mondenkind TLS
//!
//! The certificate authority ProxyBox uses to stand in for the hosts it intercepts. The CA
//! key never leaves ProxyBox; environments install the CA certificate and then trust the
//! certificates minted here, one per host, on demand.

use std::collections::HashMap;
use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex};

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, SanType, SerialNumber,
};
use rustls::crypto::ring;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::{CertifiedKey, SigningKey};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use time::{Duration, OffsetDateTime};
use tracing::{debug, info};

/// File names of the CA inside its directory.
pub const CA_KEY_FILE: &str = "ca.key";
pub const CA_CERT_FILE: &str = "ca.crt";

/// How long a minted certificate is valid.
const LEAF_VALIDITY: Duration = Duration::days(7);
/// How far back a certificate's validity starts, for clocks that run behind.
const CLOCK_SKEW: Duration = Duration::hours(1);
/// A cached certificate is reissued when less than this remains.
const RENEW_BEFORE: Duration = Duration::days(1);
/// How long the CA certificate is valid.
const CA_VALIDITY: Duration = Duration::days(10 * 365);

#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("cannot read {path}: {source}")]
    Read {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("cannot write {path}: {source}")]
    Write {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("{path} is not a PEM certificate: {source}")]
    CertificatePem {
        path: String,
        #[source]
        source: rustls_pki_types::pem::Error,
    },
    #[error("{path} is not a PEM private key: {source}")]
    KeyPem {
        path: String,
        #[source]
        source: rcgen::Error,
    },
    #[error("certificate generation failed: {0}")]
    Generate(#[from] rcgen::Error),
    #[error("{0} is not a host name a certificate can be issued for")]
    HostName(String),
    #[error("the system's random number source failed")]
    Random,
    #[error("TLS configuration: {0}")]
    Config(#[from] rustls::Error),
}

/// A minted certificate and when it should be replaced.
struct Minted {
    key: Arc<CertifiedKey>,
    renew_at: OffsetDateTime,
}

/// The certificate authority: the CA itself, and the certificates it has minted.
pub struct Authority {
    certificate_pem: String,
    issuer: Issuer<'static, KeyPair>,
    /// One key for every minted certificate; the certificates differ, the key need not.
    leaf_key: KeyPair,
    leaf_signing_key: Arc<dyn SigningKey>,
    minted: Mutex<HashMap<String, Minted>>,
}

impl Authority {
    /// Loads the CA from `dir`, or creates one there when there is none yet. The key file is
    /// readable by its owner only.
    pub fn load_or_create(dir: &Path) -> Result<Self, TlsError> {
        let key_path = dir.join(CA_KEY_FILE);
        let cert_path = dir.join(CA_CERT_FILE);
        if key_path.exists() && cert_path.exists() {
            let read = |path: &Path| {
                std::fs::read_to_string(path).map_err(|source| TlsError::Read {
                    path: path.display().to_string(),
                    source,
                })
            };
            let authority = Self::from_pem(&read(&cert_path)?, &read(&key_path)?, &key_path)?;
            info!(path = %cert_path.display(), "CA loaded");
            return Ok(authority);
        }
        let (certificate_pem, key_pem) = generate_ca()?;
        write_private(&key_path, &key_pem)?;
        std::fs::write(&cert_path, &certificate_pem).map_err(|source| TlsError::Write {
            path: cert_path.display().to_string(),
            source,
        })?;
        info!(path = %cert_path.display(), "CA created");
        Self::from_pem(&certificate_pem, &key_pem, &key_path)
    }

    /// A CA that lives only in memory; for tests and for trying things out.
    pub fn ephemeral() -> Result<Self, TlsError> {
        let (certificate_pem, key_pem) = generate_ca()?;
        Self::from_pem(&certificate_pem, &key_pem, Path::new("<memory>"))
    }

    fn from_pem(certificate_pem: &str, key_pem: &str, key_path: &Path) -> Result<Self, TlsError> {
        let certificate =
            CertificateDer::from_pem_slice(certificate_pem.as_bytes()).map_err(|source| {
                TlsError::CertificatePem {
                    path: key_path.with_file_name(CA_CERT_FILE).display().to_string(),
                    source,
                }
            })?;
        let key = KeyPair::from_pem(key_pem).map_err(|source| TlsError::KeyPem {
            path: key_path.display().to_string(),
            source,
        })?;
        let issuer = Issuer::from_ca_cert_der(&certificate, key)?;
        let leaf_key = KeyPair::generate()?;
        let leaf_signing_key =
            ring::sign::any_supported_type(&PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()))?;
        Ok(Self {
            certificate_pem: certificate_pem.to_owned(),
            issuer,
            leaf_key,
            leaf_signing_key,
            minted: Mutex::new(HashMap::new()),
        })
    }

    /// The CA certificate, PEM encoded: what environments install.
    pub fn certificate_pem(&self) -> &str {
        &self.certificate_pem
    }

    /// A certificate for `host`, minted now or taken from the cache.
    pub fn certificate_for(&self, host: &str) -> Result<Arc<CertifiedKey>, TlsError> {
        let now = OffsetDateTime::now_utc();
        let mut minted = self.minted.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = minted.get(host)
            && entry.renew_at > now
        {
            return Ok(entry.key.clone());
        }
        let key = Arc::new(self.mint(host, now)?);
        debug!(host, "certificate minted");
        minted.insert(
            host.to_owned(),
            Minted {
                key: key.clone(),
                renew_at: now + LEAF_VALIDITY - RENEW_BEFORE,
            },
        );
        Ok(key)
    }

    fn mint(&self, host: &str, now: OffsetDateTime) -> Result<CertifiedKey, TlsError> {
        // What a client may put in SNI and a certificate may carry as a DNS name.
        rustls_pki_types::DnsName::try_from(host)
            .map_err(|_| TlsError::HostName(host.to_owned()))?;
        let san = host
            .try_into()
            .map(SanType::DnsName)
            .map_err(|_| TlsError::HostName(host.to_owned()))?;
        let mut params = CertificateParams::default();
        params.subject_alt_names = vec![san];
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, host);
        params.not_before = now - CLOCK_SKEW;
        params.not_after = now + LEAF_VALIDITY;
        // Left to rcgen, the serial would be a digest of the public key, which every minted
        // certificate shares: NSS (Firefox) then refuses the second certificate it sees from
        // this issuer with that serial. Each certificate gets its own random serial.
        let mut serial = [0u8; 20];
        ring::default_provider()
            .secure_random
            .fill(&mut serial)
            .map_err(|_| TlsError::Random)?;
        serial[0] &= 0x7f; // positive, and at most 20 bytes once encoded
        params.serial_number = Some(SerialNumber::from_slice(&serial));
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        // Strict verifiers (OpenSSL's X509_STRICT, which Python 3.13 turns on) want the
        // issuer named by key identifier, not only by name.
        params.use_authority_key_identifier_extension = true;
        let certificate = params.signed_by(&self.leaf_key, &self.issuer)?;
        Ok(CertifiedKey::new(
            vec![certificate.der().clone()],
            self.leaf_signing_key.clone(),
        ))
    }

    /// A server configuration that presents a certificate for whatever host the client names,
    /// speaking HTTP/2 or HTTP/1.1, as the client prefers.
    pub fn server_config(self: &Arc<Self>) -> Result<Arc<rustls::ServerConfig>, TlsError> {
        let mut config =
            rustls::ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
                .with_safe_default_protocol_versions()?
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(Resolver(self.clone())));
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(Arc::new(config))
    }
}

impl std::fmt::Debug for Authority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Authority").finish_non_exhaustive()
    }
}

/// Mints certificates as clients name hosts.
#[derive(Debug)]
struct Resolver(Arc<Authority>);

impl ResolvesServerCert for Resolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let host = client_hello.server_name()?;
        match self.0.certificate_for(host) {
            Ok(key) => Some(key),
            Err(error) => {
                debug!(host, %error, "no certificate for the named host");
                None
            }
        }
    }
}

/// A new CA: its certificate and private key, both PEM.
fn generate_ca() -> Result<(String, String), TlsError> {
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, "mondenkind ProxyBox CA");
    params
        .distinguished_name
        .push(DnType::OrganizationName, "mondenkind");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let now = OffsetDateTime::now_utc();
    params.not_before = now - CLOCK_SKEW;
    params.not_after = now + CA_VALIDITY;
    let certificate = params.self_signed(&key)?;
    Ok((certificate.pem(), key.serialize_pem()))
}

/// Writes `contents` to `path` readable by the owner only.
fn write_private(path: &Path, contents: &str) -> Result<(), TlsError> {
    let error = |source| TlsError::Write {
        path: path.display().to_string(),
        source,
    };
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(error)?;
    file.write_all(contents.as_bytes()).map_err(error)?;
    file.sync_all().map_err(error)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rustls::RootCertStore;
    use rustls_pki_types::ServerName;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    use super::*;

    fn client_config(authority: &Authority) -> Arc<rustls::ClientConfig> {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(authority.certificate_pem().as_bytes()).unwrap())
            .unwrap();
        let mut config =
            rustls::ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Arc::new(config)
    }

    /// Handshakes a client trusting the CA against the authority's server, for `host`.
    async fn handshake(
        authority: &Arc<Authority>,
        host: &'static str,
    ) -> Result<Vec<u8>, std::io::Error> {
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let acceptor = TlsAcceptor::from(authority.server_config().unwrap());
        let server = tokio::spawn(async move {
            let mut stream = acceptor.accept(server_io).await?;
            let mut buf = [0; 5];
            stream.read_exact(&mut buf).await?;
            stream.write_all(&buf.to_ascii_uppercase()).await?;
            stream.shutdown().await?;
            Ok::<_, std::io::Error>(stream.get_ref().1.alpn_protocol().map(|p| p.to_vec()))
        });
        let connector = TlsConnector::from(client_config(authority));
        let mut stream = connector
            .connect(ServerName::try_from(host).unwrap(), client_io)
            .await?;
        stream.write_all(b"hello").await?;
        let mut reply = [0; 5];
        stream.read_exact(&mut reply).await?;
        assert_eq!(&reply, b"HELLO");
        let alpn = server.await.unwrap()?;
        assert_eq!(alpn.as_deref(), Some(b"h2".as_slice()));
        Ok(reply.to_vec())
    }

    #[tokio::test]
    async fn clients_trusting_the_ca_accept_minted_certificates() {
        let authority = Arc::new(Authority::ephemeral().unwrap());
        handshake(&authority, "api.github.com").await.unwrap();
        handshake(&authority, "example.org").await.unwrap();
        // The same host gets the cached certificate.
        let first = authority.certificate_for("api.github.com").unwrap();
        let again = authority.certificate_for("api.github.com").unwrap();
        assert!(Arc::ptr_eq(&first, &again));
        assert_eq!(authority.minted.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn a_client_trusting_another_ca_rejects_the_certificate() {
        let authority = Arc::new(Authority::ephemeral().unwrap());
        let other = Arc::new(Authority::ephemeral().unwrap());
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let acceptor = TlsAcceptor::from(authority.server_config().unwrap());
        tokio::spawn(async move {
            let _ = acceptor.accept(server_io).await;
        });
        let connector = TlsConnector::from(client_config(&other));
        let error = connector
            .connect(ServerName::try_from("example.com").unwrap(), client_io)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("certificate"), "{error}");
    }

    #[test]
    fn the_ca_is_created_once_and_loaded_afterwards() {
        let dir = std::env::temp_dir().join(format!("mondenkind-tls-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let first = Authority::load_or_create(&dir).unwrap();
        let second = Authority::load_or_create(&dir).unwrap();
        assert_eq!(first.certificate_pem(), second.certificate_pem());
        assert!(
            first
                .certificate_pem()
                .starts_with("-----BEGIN CERTIFICATE-----")
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join(CA_KEY_FILE))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn minted_certificates_name_their_issuer_by_key_identifier() {
        use x509_parser::prelude::*;
        let authority = Authority::ephemeral().unwrap();
        let ca_der =
            CertificateDer::from_pem_slice(authority.certificate_pem().as_bytes()).unwrap();
        let (_, ca) = X509Certificate::from_der(&ca_der).unwrap();
        let ca_key_id = ca
            .extensions()
            .iter()
            .find_map(|ext| match ext.parsed_extension() {
                ParsedExtension::SubjectKeyIdentifier(id) => Some(id.0.to_vec()),
                _ => None,
            })
            .expect("the CA has a subject key identifier");
        let leaf = authority.certificate_for("api.github.com").unwrap();
        let (_, leaf) = X509Certificate::from_der(&leaf.cert[0]).unwrap();
        let akid = leaf
            .extensions()
            .iter()
            .find_map(|ext| match ext.parsed_extension() {
                ParsedExtension::AuthorityKeyIdentifier(akid) => Some(akid),
                _ => None,
            })
            .expect("the leaf has an authority key identifier");
        assert_eq!(
            akid.key_identifier.as_ref().unwrap().0,
            ca_key_id.as_slice()
        );
        assert_eq!(leaf.subject().to_string(), "CN=api.github.com");
        assert!(leaf.subject_alternative_name().unwrap().is_some());
        assert!(!leaf.is_ca());
    }

    #[test]
    fn every_minted_certificate_has_its_own_serial_number() {
        use x509_parser::prelude::*;
        let authority = Authority::ephemeral().unwrap();
        let serial = |host: &str| {
            let key = authority.certificate_for(host).unwrap();
            let (_, certificate) = X509Certificate::from_der(&key.cert[0]).unwrap();
            assert!(certificate.raw_serial().len() <= 20, "{host}");
            assert!(
                certificate.raw_serial()[0] & 0x80 == 0,
                "{host}: negative serial"
            );
            certificate.raw_serial().to_vec()
        };
        let github = serial("api.github.com");
        let example = serial("example.org");
        assert_ne!(github, example);
        // The cache hands out the same certificate, serial included.
        assert_eq!(serial("api.github.com"), github);
    }

    #[test]
    fn hosts_that_are_not_names_get_no_certificate() {
        let authority = Authority::ephemeral().unwrap();
        assert!(matches!(
            authority.certificate_for("not a host"),
            Err(TlsError::HostName(_))
        ));
    }
}
