//! How secrets are defined: what each one is and where its value comes from.
//!
//! The store keeps no secret values. A definition names the file the value is read from, and
//! ProxyBox reads it when the secret is used, so that values never pass through the store or
//! the definitions file. A kind that derives values, such as a GitHub App, keeps its own
//! definition here and the file holds the material the values are derived from.

use std::path::PathBuf;

use mondenkind_core::Scope;

use crate::github::{GithubApp, GithubAppConfig, GithubAppError, ScopeError};

/// What a secret is, which tells how it is used: how it is injected into requests, the
/// environment variable it is usually handed over in, and what a scope means for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SecretKind {
    /// A value with no known shape; handed over as it is.
    Opaque,
    /// A GitHub token: a personal access token, or a token issued by a GitHub App.
    GithubToken,
    /// A GitHub App whose private key is the value's source; installation tokens are
    /// derived from it, narrowed by scope.
    GithubApp(GithubApp),
}

/// The kinds, as written in definitions.
pub const KIND_NAMES: [&str; 3] = ["opaque", "github-token", "github-app"];

impl SecretKind {
    /// The kind's name in definitions and rows.
    pub fn name(&self) -> &'static str {
        match self {
            SecretKind::Opaque => "opaque",
            SecretKind::GithubToken => "github-token",
            SecretKind::GithubApp(_) => "github-app",
        }
    }

    /// The environment variable tools of this kind expect, if there is a convention: what
    /// `gh` reads for github.com, or for any other host.
    pub fn default_env(&self) -> Option<&'static str> {
        match self {
            SecretKind::Opaque => None,
            SecretKind::GithubToken => Some("GITHUB_TOKEN"),
            SecretKind::GithubApp(app) if app.is_github_com() => Some("GITHUB_TOKEN"),
            SecretKind::GithubApp(_) => Some("GH_ENTERPRISE_TOKEN"),
        }
    }

    /// A kind from its name and its stored configuration (JSON; `{}` for kinds without one).
    pub fn from_parts(name: &str, config: &str) -> Result<Self, KindError> {
        match name {
            "opaque" => Ok(SecretKind::Opaque),
            "github-token" => Ok(SecretKind::GithubToken),
            "github-app" => {
                let config: GithubAppConfig =
                    serde_json::from_str(config).map_err(|e| KindError::Config(e.to_string()))?;
                Ok(SecretKind::GithubApp(GithubApp::from_config(config)?))
            }
            other => Err(KindError::Unknown(UnknownSecretKind(other.to_owned()))),
        }
    }

    /// The name and the configuration (JSON) a row holds.
    pub fn to_parts(&self) -> (&'static str, String) {
        let config = match self {
            SecretKind::Opaque | SecretKind::GithubToken => "{}".to_owned(),
            SecretKind::GithubApp(app) => {
                serde_json::to_string(&app.to_config()).expect("plain data")
            }
        };
        (self.name(), config)
    }

    /// Whether `scope` fits this kind and its definition.
    pub fn check_scope(&self, scope: &Scope) -> Result<(), ScopeError> {
        match self {
            SecretKind::Opaque | SecretKind::GithubToken => {
                if scope.is_empty() {
                    Ok(())
                } else {
                    Err(ScopeError::NotScopable)
                }
            }
            SecretKind::GithubApp(app) => app.narrow(scope).map(|_| ()),
        }
    }
}

/// Why a name and configuration do not make a kind.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum KindError {
    #[error("{0}")]
    Unknown(#[from] UnknownSecretKind),
    #[error("github-app configuration: {0}")]
    Config(String),
    #[error("github-app: {0}")]
    GithubApp(#[from] GithubAppError),
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("unknown secret kind {0:?}; known kinds: {known}", known = KIND_NAMES.join(", "))]
pub struct UnknownSecretKind(pub String);

/// Where a secret's value comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SecretSource {
    /// A file on ProxyBox, read when the secret is used; surrounding whitespace is ignored.
    /// For a GitHub App, the private key in PEM.
    File(PathBuf),
}

/// A secret as an administrator defines it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretSpec {
    pub kind: SecretKind,
    pub source: SecretSource,
    /// The environment variable to hand the value over in; [`SecretKind::default_env`]
    /// unless the definition says otherwise.
    pub env: Option<String>,
    /// Shown to approvers and to the environment.
    pub description: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_round_trip_through_their_parts() {
        for name in KIND_NAMES {
            let config = if name == "github-app" {
                r#"{"app_id":1,"installations":[{"id":2,"repositories":["a/*"],"permissions":{"contents":"read"}}]}"#
            } else {
                "{}"
            };
            let kind = SecretKind::from_parts(name, config).unwrap();
            assert_eq!(kind.name(), name);
            let (again, config_again) = kind.to_parts();
            assert_eq!(again, name);
            assert_eq!(SecretKind::from_parts(again, &config_again).unwrap(), kind);
        }
        let error = SecretKind::from_parts("aws", "{}").unwrap_err();
        assert_eq!(
            error.to_string(),
            "unknown secret kind \"aws\"; known kinds: opaque, github-token, github-app"
        );
        assert!(matches!(
            SecretKind::from_parts("github-app", r#"{"app_id":1}"#).unwrap_err(),
            KindError::GithubApp(GithubAppError::NoInstallations)
        ));
        assert!(matches!(
            SecretKind::from_parts("github-app", "nope").unwrap_err(),
            KindError::Config(_)
        ));
        assert_eq!(SecretKind::GithubToken.default_env(), Some("GITHUB_TOKEN"));
        assert_eq!(SecretKind::Opaque.default_env(), None);
    }

    #[test]
    fn plain_kinds_take_no_scope() {
        let scope = Scope::from([("repositories".to_owned(), "a/b".to_owned())]);
        assert_eq!(SecretKind::Opaque.check_scope(&Scope::new()), Ok(()));
        assert_eq!(
            SecretKind::GithubToken.check_scope(&scope),
            Err(ScopeError::NotScopable)
        );
    }
}
