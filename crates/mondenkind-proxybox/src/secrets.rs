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
            reason: "it is no longer declared".to_owned(),
        })
}

/// Reads the value from its source. Blocking, but sources are local and small.
pub fn read_value(secret: &SecretRef, spec: &SecretSpec) -> Result<Secret, SecretError> {
    match &spec.source {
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
    /// For tokens minted on demand, when GitHub stops taking them.
    pub expires_at: Option<Timestamp>,
}

/// The value of `secret` as `spec` and the grant's `scope` say: read from its file, or
/// minted through `minter` for a GitHub App. Takes no lock, so it may wait on GitHub.
pub async fn resolve(
    secret: &SecretRef,
    spec: &SecretSpec,
    scope: &Scope,
    minter: &Minter,
) -> Result<Value, SecretError> {
    match &spec.kind {
        SecretKind::Opaque | SecretKind::GithubToken => Ok(Value {
            secret: read_value(secret, spec)?,
            expires_at: None,
        }),
        SecretKind::GithubApp(app) => {
            let SecretSource::File(key_path) = &spec.source;
            let issued = minter
                .token_for(secret, app, key_path, scope)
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
            env: None,
            description: String::new(),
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
