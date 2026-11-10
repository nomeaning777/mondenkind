//! An OpenID Connect issuer of ProxyBox's own: short-lived tokens that say which environment
//! is calling, signed with a key ProxyBox keeps, for identity providers that trust it (GCP's
//! Workload Identity Federation, to begin with). Nothing about the provider lives here: the
//! issuer signs what it is told, and publishes the public half of its key as a JWKS for the
//! provider to be given.
//!
//! The key is an ES256 (P-256) key in a PKCS#8 file, made when there is none and kept, so
//! that the JWKS uploaded once stays good. Its `kid` is the RFC 7638 thumbprint.

use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jiff::{SignedDuration, Timestamp};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use serde_json::{Map, Value, json};
use tracing::info;

#[derive(Debug, thiserror::Error)]
pub enum OidcError {
    #[error("cannot read the signing key {path}: {source}")]
    Read {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("cannot write the signing key {path}: {source}")]
    Write {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("the signing key is not a P-256 key in PKCS#8")]
    Key,
    #[error("the random generator failed")]
    Random,
    #[error("signing failed")]
    Sign,
    #[error("not a token of this issuer's: {0}")]
    NotOurs(&'static str),
}

/// What a token says, besides who issued it and when: whom it is for, whom it is about, and
/// anything else the provider was told to expect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Token {
    /// `sub`: the environment, for the provider to know by.
    pub subject: String,
    /// `aud`: the provider's own name for itself.
    pub audience: String,
    /// From `iat` to `exp`.
    pub lifetime: SignedDuration,
    /// Further claims, as the provider maps them; none may be a registered one.
    pub claims: Map<String, Value>,
}

/// Signs tokens with one key and tells the world about the key.
pub struct Issuer {
    issuer: String,
    key: EcdsaKeyPair,
    /// The public key as an uncompressed point, for verifying what was signed here.
    public: Vec<u8>,
    kid: String,
    jwk: Value,
    rng: SystemRandom,
}

impl std::fmt::Debug for Issuer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Issuer")
            .field("issuer", &self.issuer)
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

/// The DER inside a PEM `PRIVATE KEY` block, or `bytes` as they are when they are not PEM.
fn pem_to_der(bytes: &[u8]) -> Result<Vec<u8>, OidcError> {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Ok(bytes.to_vec());
    };
    let Some(start) = text.find("-----BEGIN ") else {
        return Ok(bytes.to_vec());
    };
    let body = text[start..]
        .lines()
        .skip(1)
        .take_while(|line| !line.starts_with("-----END "))
        .collect::<String>();
    base64::engine::general_purpose::STANDARD
        .decode(body.trim())
        .map_err(|_| OidcError::Key)
}

impl Issuer {
    /// The issuer with the key at `path`: PKCS#8, as DER or as PEM (`BEGIN PRIVATE KEY`, what
    /// openssl and Pulumi's tls provider write); made there (mode 0600, DER) when there is none.
    pub fn open(path: &Path, issuer: impl Into<String>) -> Result<Self, OidcError> {
        let shown = path.display().to_string();
        match std::fs::read(path) {
            Ok(bytes) => Self::from_pkcs8(&pem_to_der(&bytes)?, issuer),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let rng = SystemRandom::new();
                let der = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
                    .map_err(|_| OidcError::Random)?;
                write_private(path, der.as_ref()).map_err(|source| OidcError::Write {
                    path: shown.clone(),
                    source,
                })?;
                let issuer = Self::from_pkcs8(der.as_ref(), issuer)?;
                info!(path = %shown, kid = %issuer.kid, "made a signing key for the OIDC issuer");
                Ok(issuer)
            }
            Err(source) => Err(OidcError::Read {
                path: shown,
                source,
            }),
        }
    }

    /// The issuer with a key given as PKCS#8 DER.
    pub fn from_pkcs8(der: &[u8], issuer: impl Into<String>) -> Result<Self, OidcError> {
        let rng = SystemRandom::new();
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der, &rng)
            .map_err(|_| OidcError::Key)?;
        // An uncompressed point: 0x04, then x and y of 32 bytes each.
        let point = key.public_key().as_ref();
        if point.len() != 65 || point[0] != 4 {
            return Err(OidcError::Key);
        }
        let (x, y) = (
            URL_SAFE_NO_PAD.encode(&point[1..33]),
            URL_SAFE_NO_PAD.encode(&point[33..]),
        );
        // RFC 7638: the SHA-256 of the required members, in lexicographic order, no spaces.
        let thumbprint = ring::digest::digest(
            &ring::digest::SHA256,
            format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#).as_bytes(),
        );
        let kid = URL_SAFE_NO_PAD.encode(thumbprint.as_ref());
        let jwk = json!({
            "kty": "EC",
            "crv": "P-256",
            "x": x,
            "y": y,
            "kid": kid,
            "use": "sig",
            "alg": "ES256",
        });
        Ok(Self {
            issuer: issuer.into(),
            public: point.to_vec(),
            key,
            kid,
            jwk,
            rng,
        })
    }

    /// The claims of `token` if this issuer signed it and it is good at `now`; else why not.
    /// Audience and subject are the caller's to check.
    pub fn verify(&self, token: &str, now: Timestamp) -> Result<Map<String, Value>, OidcError> {
        let mut parts = token.split('.');
        let (Some(header), Some(payload), Some(signature), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(OidcError::NotOurs("not three parts"));
        };
        let decode = |part: &str, what: &'static str| {
            URL_SAFE_NO_PAD
                .decode(part)
                .map_err(|_| OidcError::NotOurs(what))
        };
        let head: Value = serde_json::from_slice(&decode(header, "header")?)
            .map_err(|_| OidcError::NotOurs("header"))?;
        if head["alg"] != "ES256" || head["kid"] != self.kid.as_str() {
            return Err(OidcError::NotOurs("another key"));
        }
        ring::signature::UnparsedPublicKey::new(
            &ring::signature::ECDSA_P256_SHA256_FIXED,
            &self.public,
        )
        .verify(
            format!("{header}.{payload}").as_bytes(),
            &decode(signature, "signature")?,
        )
        .map_err(|_| OidcError::NotOurs("signature"))?;
        let claims: Map<String, Value> = serde_json::from_slice(&decode(payload, "claims")?)
            .map_err(|_| OidcError::NotOurs("claims"))?;
        if claims.get("iss").and_then(Value::as_str) != Some(self.issuer.as_str()) {
            return Err(OidcError::NotOurs("issuer"));
        }
        let expires = claims
            .get("exp")
            .and_then(Value::as_i64)
            .ok_or(OidcError::NotOurs("exp"))?;
        if expires <= now.as_second() {
            return Err(OidcError::NotOurs("expired"));
        }
        Ok(claims)
    }

    /// The `iss` claim.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The key's id, as tokens name it in their header.
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// The JSON Web Key Set the provider is to be given: this one key.
    pub fn jwks(&self) -> Value {
        json!({ "keys": [self.jwk] })
    }

    /// A signed token, good from `now` for the token's lifetime.
    pub fn issue(&self, token: &Token, now: Timestamp) -> Result<String, OidcError> {
        let mut jti = [0u8; 16];
        self.rng.fill(&mut jti).map_err(|_| OidcError::Random)?;
        let mut claims = token.claims.clone();
        claims.insert("iss".into(), json!(self.issuer));
        claims.insert("sub".into(), json!(token.subject));
        claims.insert("aud".into(), json!(token.audience));
        claims.insert("iat".into(), json!(now.as_second()));
        claims.insert("exp".into(), json!((now + token.lifetime).as_second()));
        claims.insert("jti".into(), json!(URL_SAFE_NO_PAD.encode(jti)));
        let header = json!({ "alg": "ES256", "typ": "JWT", "kid": self.kid });
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(Value::Object(claims).to_string())
        );
        // Fixed-length r || s, which is what JWS wants.
        let signature = self
            .key
            .sign(&self.rng, signing_input.as_bytes())
            .map_err(|_| OidcError::Sign)?;
        Ok(format!(
            "{signing_input}.{}",
            URL_SAFE_NO_PAD.encode(signature.as_ref())
        ))
    }
}

/// Writes `bytes` to `path`, readable by nobody else, creating the directory.
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

    if let Some(parent) = path.parent() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

#[cfg(test)]
mod tests {
    use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};

    use super::*;

    fn decode(part: &str) -> Vec<u8> {
        URL_SAFE_NO_PAD.decode(part).unwrap()
    }

    fn temp_key_path() -> std::path::PathBuf {
        std::env::temp_dir()
            .join(format!("mondenkind-oidc-{}", uuid::Uuid::new_v4()))
            .join("issuer.p8")
    }

    #[test]
    fn the_key_file_may_be_pem() {
        let der_path = temp_key_path();
        let from_der = Issuer::open(&der_path, "https://proxybox.example").unwrap();
        let der = std::fs::read(&der_path).unwrap();
        let body = base64::engine::general_purpose::STANDARD.encode(&der);
        let mut pem = String::from("-----BEGIN PRIVATE KEY-----\n");
        for chunk in body.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(chunk).unwrap());
            pem.push('\n');
        }
        pem.push_str("-----END PRIVATE KEY-----\n");
        let pem_path = der_path.with_extension("pem");
        std::fs::write(&pem_path, pem).unwrap();
        let from_pem = Issuer::open(&pem_path, "https://proxybox.example").unwrap();
        assert_eq!(from_pem.kid(), from_der.kid());
        assert_eq!(from_pem.jwks(), from_der.jwks());
    }

    #[test]
    fn tokens_carry_the_claims_and_verify_with_the_published_key() {
        let path = temp_key_path();
        let issuer = Issuer::open(&path, "https://proxybox.example").unwrap();
        let now = Timestamp::from_second(1_700_000_000).unwrap();
        let mut claims = Map::new();
        claims.insert("role".into(), json!("deploy"));
        let token = issuer
            .issue(
                &Token {
                    subject: "dev".into(),
                    audience: "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/x".into(),
                    lifetime: SignedDuration::from_mins(10),
                    claims,
                },
                now,
            )
            .unwrap();

        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3);
        let header: Value = serde_json::from_slice(&decode(parts[0])).unwrap();
        assert_eq!(header["alg"], "ES256");
        assert_eq!(header["kid"], issuer.kid());
        let payload: Value = serde_json::from_slice(&decode(parts[1])).unwrap();
        assert_eq!(payload["iss"], "https://proxybox.example");
        assert_eq!(payload["sub"], "dev");
        assert_eq!(payload["aud"].as_str().unwrap(), token_audience());
        assert_eq!(payload["iat"], 1_700_000_000);
        assert_eq!(payload["exp"], 1_700_000_600);
        assert_eq!(payload["role"], "deploy");
        assert!(payload["jti"].as_str().unwrap().len() >= 20);

        // The JWKS holds the key that verifies it.
        let jwks = issuer.jwks();
        let jwk = &jwks["keys"][0];
        assert_eq!(jwk["kid"], issuer.kid());
        assert_eq!(jwk["crv"], "P-256");
        let mut point = vec![4u8];
        point.extend(decode(jwk["x"].as_str().unwrap()));
        point.extend(decode(jwk["y"].as_str().unwrap()));
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &point)
            .verify(
                format!("{}.{}", parts[0], parts[1]).as_bytes(),
                &decode(parts[2]),
            )
            .expect("the signature verifies");
    }

    fn token_audience() -> &'static str {
        "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/x"
    }

    #[test]
    fn the_issuer_verifies_its_own_tokens_and_no_other() {
        let issuer = Issuer::open(&temp_key_path(), "https://proxybox.example").unwrap();
        let now = Timestamp::from_second(1_700_000_000).unwrap();
        let token = Token {
            subject: "dev".into(),
            audience: "aud".into(),
            lifetime: SignedDuration::from_mins(10),
            claims: Map::new(),
        };
        let signed = issuer.issue(&token, now).unwrap();
        let claims = issuer
            .verify(&signed, now + SignedDuration::from_mins(5))
            .unwrap();
        assert_eq!(claims["sub"], "dev");
        assert!(matches!(
            issuer.verify(&signed, now + SignedDuration::from_mins(11)),
            Err(OidcError::NotOurs("expired"))
        ));
        // Another issuer's token, and a token tampered with.
        let other = Issuer::open(&temp_key_path(), "https://proxybox.example").unwrap();
        assert!(matches!(
            issuer.verify(&other.issue(&token, now).unwrap(), now),
            Err(OidcError::NotOurs("another key"))
        ));
        let mut parts: Vec<String> = signed.split('.').map(str::to_owned).collect();
        parts[1] = URL_SAFE_NO_PAD
            .encode(r#"{"sub":"other","iss":"https://proxybox.example","exp":1800000000}"#);
        assert!(matches!(
            issuer.verify(&parts.join("."), now),
            Err(OidcError::NotOurs("signature"))
        ));
        assert!(matches!(
            issuer.verify("nonsense", now),
            Err(OidcError::NotOurs(_))
        ));
    }

    #[test]
    fn the_key_is_kept_private_and_comes_back_as_itself() {
        use std::os::unix::fs::PermissionsExt;

        let path = temp_key_path();
        let first = Issuer::open(&path, "https://proxybox.example").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let again = Issuer::open(&path, "https://proxybox.example").unwrap();
        assert_eq!(again.kid(), first.kid());
        assert_eq!(again.jwks(), first.jwks());

        let other = Issuer::open(&temp_key_path(), "https://proxybox.example").unwrap();
        assert_ne!(other.kid(), first.kid());
    }

    #[test]
    fn a_file_that_is_not_a_key_is_refused() {
        let path = temp_key_path();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"not a key").unwrap();
        assert!(matches!(
            Issuer::open(&path, "https://proxybox.example"),
            Err(OidcError::Key)
        ));
    }
}
