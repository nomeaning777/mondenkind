//! Handing secrets to environments: which secret a name means, and its value.
//!
//! Values are read from their source when asked for and never kept. Every read is recorded.

use std::fmt;

use jiff::Timestamp;
use mondenkind_core::{
    Grant, IsolatedEnvironment, Provenance, Scope, SecretLookupError, SecretName, SecretRef,
};
use mondenkind_store::{SecretKind, SecretSource, SecretSpec};
use tracing::{info, warn};

use crate::github::{MintError, Minter};
use crate::state::PersistentPolicy;
use crate::supplies::Supplies;

/// A secret's value. Never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    pub(crate) fn new(value: String) -> Self {
        Self(value)
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(redacted)")
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SecretError {
    #[error("{0}")]
    NotFound(SecretRefError),
    #[error("{0}")]
    Lookup(#[from] SecretLookupError),
    /// Granted, but the definitions no longer declare it, or its value cannot be read.
    #[error("secret {secret} is unavailable: {reason}")]
    Unavailable { secret: SecretRef, reason: String },
    /// Its owner keeps it for ProxyBox to put into requests; its value is not handed out.
    #[error(
        "secret {0} is not handed out: ProxyBox puts it into requests by itself, and tools that insist on a value take the placeholder `mondenkind-injected`"
    )]
    NotReadable(SecretRef),
    /// The grant's scope does not say which account the token is for.
    #[error("secret {secret}: {reason}")]
    NeedsScope { secret: SecretRef, reason: String },
}

/// Why a qualified name was refused.
#[derive(Debug, thiserror::Error)]
pub enum SecretRefError {
    #[error("{0}")]
    Malformed(#[from] mondenkind_core::SecretRefError),
    #[error("no grant for secret {0}")]
    NotGranted(SecretRef),
}

/// The secret `environment` means by `name`: a qualified reference as it is, a bare name by
/// the policy's rule (the owner's, else the only one). Returns the grant that allows it.
pub fn find_grant(
    policy: &PersistentPolicy,
    environment: &IsolatedEnvironment,
    name: &str,
    now: Timestamp,
) -> Result<(SecretRef, Grant), SecretError> {
    let secret = if name.contains('/') {
        name.parse::<SecretRef>()
            .map_err(|e| SecretError::NotFound(SecretRefError::Malformed(e)))?
    } else {
        let bare = SecretName::new(name).map_err(|e| {
            SecretError::NotFound(SecretRefError::Malformed(
                mondenkind_core::SecretRefError::Name(e),
            ))
        })?;
        policy.resolve_secret(environment, &bare, now)?
    };
    let grant = policy
        .secret_grants(environment, now)
        .find(|grant| grant.permission.secret().is_some_and(|(s, _)| *s == secret))
        .ok_or_else(|| SecretError::NotFound(SecretRefError::NotGranted(secret.clone())))?;
    Ok((secret, grant))
}

/// The definition behind a granted secret, or why it is unusable.
pub fn spec<'a>(
    policy: &'a PersistentPolicy,
    secret: &SecretRef,
) -> Result<&'a SecretSpec, SecretError> {
    policy
        .definitions()
        .secret(&secret.owner, &secret.name)
        .ok_or_else(|| SecretError::Unavailable {
            secret: secret.clone(),
            reason: "neither the definitions nor its owner hold it; its owner stores one with `mondenkind user secret put`".to_owned(),
        })
}

/// The value to put into a request or to hand out: read from its source, or, of a secret
/// that is supplied, the value held or asked for now ([`crate::supplies`]). With the time
/// until which a supplied one is good.
pub async fn obtain(
    secret: &SecretRef,
    spec: &SecretSpec,
    supplies: &Supplies,
) -> Result<Value, SecretError> {
    if spec.source != SecretSource::Supplied {
        return Ok(Value {
            secret: read_value(secret, spec)?,
            expires_at: None,
        });
    }
    let supplied = supplies
        .value(secret, crate::supplies::WAIT)
        .await
        .map_err(|error| SecretError::Unavailable {
            secret: secret.clone(),
            reason: error.to_string(),
        })?;
    Ok(Value {
        secret: supplied.value,
        expires_at: Some(supplied.until),
    })
}

/// Reads the value from its source. Blocking, but sources are local and small.
pub fn read_value(secret: &SecretRef, spec: &SecretSpec) -> Result<Secret, SecretError> {
    read_source(secret, &spec.source)
}

/// The key that seals the secrets owners store (`[secrets] key_file`): AES-256-GCM, a
/// fresh nonce per value, the secret's name as associated data, so that a sealed value moved
/// to another secret does not open.
pub struct Vault {
    key: ring::aead::LessSafeKey,
}

impl fmt::Debug for Vault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Vault(redacted)")
    }
}

/// The vault once ProxyBox has opened it; none when `[secrets]` is not configured.
static VAULT: std::sync::OnceLock<Vault> = std::sync::OnceLock::new();

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("secrets key {path}: {source}")]
    Io {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("secrets key {0}: not 32 bytes in base64")]
    Malformed(std::path::PathBuf),
}

impl Vault {
    /// The key in `path`, made there (32 random bytes, base64, mode 0600) when missing.
    pub fn from_key_file(path: &std::path::Path) -> Result<Self, VaultError> {
        use base64::Engine;
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;

        let io = |source| VaultError::Io {
            path: path.to_owned(),
            source,
        };
        let engine = base64::engine::general_purpose::STANDARD;
        let bytes = if path.exists() {
            let text = std::fs::read_to_string(path).map_err(io)?;
            engine
                .decode(text.trim())
                .map_err(|_| VaultError::Malformed(path.to_owned()))?
        } else {
            let mut bytes = vec![0u8; 32];
            ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes)
                .map_err(|_| io(std::io::Error::other("no system randomness")))?;
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(io)?;
            }
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .map_err(io)?;
            file.write_all(format!("{}\n", engine.encode(&bytes)).as_bytes())
                .map_err(io)?;
            info!(path = %path.display(), "made the key that seals owners' secrets");
            bytes
        };
        let key = ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, &bytes)
            .map_err(|_| VaultError::Malformed(path.to_owned()))?;
        Ok(Self {
            key: ring::aead::LessSafeKey::new(key),
        })
    }

    /// Makes this the vault every read uses; false when one is already.
    pub fn install(self) -> bool {
        VAULT.set(self).is_ok()
    }

    /// `value` sealed for `secret`: the nonce and the sealed bytes.
    pub fn seal(&self, secret: &SecretRef, value: &str) -> (Vec<u8>, Vec<u8>) {
        let mut nonce = [0u8; 12];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut nonce)
            .expect("system randomness");
        let mut sealed = value.as_bytes().to_vec();
        self.key
            .seal_in_place_append_tag(
                ring::aead::Nonce::assume_unique_for_key(nonce),
                ring::aead::Aad::from(secret.to_string().as_bytes()),
                &mut sealed,
            )
            .expect("sealing a small value");
        (nonce.to_vec(), sealed)
    }

    /// The value sealed for `secret`, when it opens.
    pub fn open(&self, secret: &SecretRef, nonce: &[u8], sealed: &[u8]) -> Option<Secret> {
        let nonce = ring::aead::Nonce::try_assume_unique_for_key(nonce).ok()?;
        let mut bytes = sealed.to_vec();
        let opened = self
            .key
            .open_in_place(
                nonce,
                ring::aead::Aad::from(secret.to_string().as_bytes()),
                &mut bytes,
            )
            .ok()?;
        String::from_utf8(opened.to_vec()).ok().map(Secret)
    }
}

/// The vault every read uses, when ProxyBox keeps owners' secrets.
pub fn vault() -> Option<&'static Vault> {
    VAULT.get()
}

/// For tests: a vault, installed once for the whole test binary.
#[cfg(test)]
pub(crate) fn test_vault() -> &'static Vault {
    VAULT.get_or_init(|| {
        let path = std::env::temp_dir()
            .join(format!("mondenkind-vault-{}", uuid::Uuid::new_v4()))
            .join("secrets.key");
        Vault::from_key_file(&path).unwrap()
    })
}

/// Reads a value from `source`: a file, or what its owner stored, opened with the vault.
/// A secret ProxyBox issues has no value of its own to read, and one that is supplied has none
/// here ([`obtain`]).
pub fn read_source(secret: &SecretRef, source: &SecretSource) -> Result<Secret, SecretError> {
    match source {
        SecretSource::Issued => Err(SecretError::Unavailable {
            secret: secret.clone(),
            reason: "it has no value of its own: ProxyBox makes each one".to_owned(),
        }),
        // [`obtain`] asks for it; what comes here cannot wait for an answer.
        SecretSource::Supplied => Err(SecretError::Unavailable {
            secret: secret.clone(),
            reason: "its value is supplied when a request wants it, which is not done here"
                .to_owned(),
        }),
        SecretSource::Stored { nonce, sealed } => {
            let unavailable = |reason: &str| SecretError::Unavailable {
                secret: secret.clone(),
                reason: reason.to_owned(),
            };
            let vault = vault().ok_or_else(|| {
                unavailable(
                    "ProxyBox keeps no owners' secrets ([secrets] key_file is not configured)",
                )
            })?;
            vault
                .open(secret, nonce, sealed)
                .ok_or_else(|| unavailable("its stored value does not open with ProxyBox's key"))
        }
        SecretSource::File(path) => {
            let text = std::fs::read_to_string(path).map_err(|e| SecretError::Unavailable {
                secret: secret.clone(),
                reason: format!("cannot read {}: {e}", path.display()),
            })?;
            let value = text.trim();
            if value.is_empty() {
                return Err(SecretError::Unavailable {
                    secret: secret.clone(),
                    reason: format!("{} is empty", path.display()),
                });
            }
            Ok(Secret(value.to_owned()))
        }
    }
}

/// A value ready to hand out, and when it stops being good on its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Value {
    pub secret: Secret,
    /// For tokens minted on demand, when GitHub stops taking them; for a secret that is
    /// supplied, when it is asked for again.
    pub expires_at: Option<Timestamp>,
}

/// The value of `secret` to hand out, as `spec` and the grant's `scope` say: read from its
/// file, asked of whoever supplies it, or minted through `minter` for a GitHub App. Only a
/// readable secret has one to hand out. Holds no lock while it waits.
pub async fn resolve(
    secret: &SecretRef,
    spec: &SecretSpec,
    scope: &Scope,
    minter: &Minter,
    supplies: &Supplies,
) -> Result<Value, SecretError> {
    if !spec.readable || !spec.kind.may_be_readable() {
        return Err(SecretError::NotReadable(secret.clone()));
    }
    match &spec.kind {
        SecretKind::Opaque | SecretKind::GithubToken => obtain(secret, spec, supplies).await,
        SecretKind::GithubApp(app) => {
            let issued = minter
                .token_for(secret, app, &spec.source, scope)
                .await
                .map_err(|error| match error {
                    MintError::SeveralAccounts { .. } => SecretError::NeedsScope {
                        secret: secret.clone(),
                        reason: error.to_string(),
                    },
                    other => SecretError::Unavailable {
                        secret: secret.clone(),
                        reason: other.to_string(),
                    },
                })?;
            Ok(Value {
                secret: issued.token,
                expires_at: Some(issued.expires_at),
            })
        }
        SecretKind::GithubOauthApp(_)
        | SecretKind::GithubUser(_)
        | SecretKind::GoogleOauthClient(_)
        | SecretKind::GoogleUser(_)
        | SecretKind::PagerdutyApp(_)
        | SecretKind::PagerdutyUser(_)
        | SecretKind::SlackOauthApp(_)
        | SecretKind::SlackUser(_)
        | SecretKind::SshKey(_)
        | SecretKind::KubernetesServiceAccount(_) => Err(SecretError::NotReadable(secret.clone())),
    }
}

/// Records that `environment` took `secret`'s value. A failed record does not withhold the
/// value; it is logged.
pub fn record_hand_out(
    policy: &PersistentPolicy,
    environment: &IsolatedEnvironment,
    secret: &SecretRef,
    now: Timestamp,
) {
    info!(environment = %environment.id, %secret, "secret read");
    if let Err(error) = policy
        .store()
        .record_secret_read(&environment.id, secret, now)
    {
        warn!(environment = %environment.id, %secret, %error, "secret read not recorded");
    }
}

/// `set:<id>` or `request:<id>`: where a grant came from, for the environment.
pub fn source_of(grant: &Grant) -> String {
    match &grant.provenance {
        Provenance::Static { permission_set, .. } => format!("set:{permission_set}"),
        Provenance::Approved { request, .. } => format!("request:{request}"),
    }
}

/// When a grant stops, if it does.
pub fn expiry_of(grant: &Grant) -> Option<Timestamp> {
    match &grant.provenance {
        Provenance::Static { .. } => None,
        Provenance::Approved { expires_at, .. } => *expires_at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_vault_seals_for_one_secret_and_keeps_its_key() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("mondenkind-vault-{}", uuid::Uuid::new_v4()));
        let path = dir.join("secrets.key");
        let vault = Vault::from_key_file(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let github: SecretRef = "user:alice/github".parse().unwrap();
        let (nonce, sealed) = vault.seal(&github, "ghp_alice");
        assert!(
            !sealed.windows(9).any(|w| w == b"ghp_alice"),
            "sealed, not stored"
        );
        assert_eq!(
            vault.open(&github, &nonce, &sealed).unwrap().expose(),
            "ghp_alice"
        );
        // The same value sealed twice reads differently: a fresh nonce each time.
        assert_ne!(
            vault.seal(&github, "ghp_alice"),
            (nonce.clone(), sealed.clone())
        );
        // Moved to another secret, or tampered with, it does not open.
        let other: SecretRef = "user:mallory/github".parse().unwrap();
        assert!(vault.open(&other, &nonce, &sealed).is_none());
        let mut tampered = sealed.clone();
        tampered[0] ^= 1;
        assert!(vault.open(&github, &nonce, &tampered).is_none());
        // The key is kept: opened again, it opens what it sealed; another key does not.
        let again = Vault::from_key_file(&path).unwrap();
        assert_eq!(
            again.open(&github, &nonce, &sealed).unwrap().expose(),
            "ghp_alice"
        );
        let stranger = Vault::from_key_file(&dir.join("other.key")).unwrap();
        assert!(stranger.open(&github, &nonce, &sealed).is_none());
        std::fs::write(dir.join("bad.key"), "not base64!").unwrap();
        assert!(matches!(
            Vault::from_key_file(&dir.join("bad.key")),
            Err(VaultError::Malformed(_))
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn values_are_not_printed() {
        assert_eq!(
            format!("{:?}", Secret("hunter2".into())),
            "Secret(redacted)"
        );
    }

    #[test]
    fn file_values_are_trimmed_and_must_not_be_empty() {
        let dir = std::env::temp_dir().join(format!("mondenkind-secret-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("token");
        std::fs::write(&path, "  ghp_abc\n").unwrap();
        let secret: SecretRef = "user:alice/github-token".parse().unwrap();
        let spec = SecretSpec {
            kind: mondenkind_store::SecretKind::GithubToken,
            source: SecretSource::File(path.clone()),
            description: String::new(),
            readable: false,
        };
        assert_eq!(read_value(&secret, &spec).unwrap().expose(), "ghp_abc");

        std::fs::write(&path, "\n").unwrap();
        let error = read_value(&secret, &spec).unwrap_err();
        assert!(error.to_string().contains("is empty"), "{error}");

        std::fs::remove_dir_all(&dir).unwrap();
        let error = read_value(&secret, &spec).unwrap_err();
        assert!(error.to_string().contains("cannot read"), "{error}");
    }
}
