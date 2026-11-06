//! How secrets are defined: what each one is and where its value comes from.
//!
//! The store keeps no secret values. A definition names the file the value is read from, and
//! ProxyBox reads it when the secret is used, so that values never pass through the store or
//! the definitions file.

use std::path::PathBuf;
use std::str::FromStr;

/// What a secret is, which tells how it is used: how it is injected into requests, and the
/// environment variable it is usually handed over in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretKind {
    /// A value with no known shape; handed over as it is.
    Opaque,
    /// A GitHub token: a personal access token, or a token issued by a GitHub App.
    GithubToken,
}

impl SecretKind {
    /// Every kind, as written in definitions.
    pub const ALL: [SecretKind; 2] = [SecretKind::Opaque, SecretKind::GithubToken];

    /// The kind's name in definitions and rows.
    pub fn as_str(self) -> &'static str {
        match self {
            SecretKind::Opaque => "opaque",
            SecretKind::GithubToken => "github-token",
        }
    }

    /// The environment variable tools of this kind expect, if there is a convention.
    pub fn default_env(self) -> Option<&'static str> {
        match self {
            SecretKind::Opaque => None,
            SecretKind::GithubToken => Some("GITHUB_TOKEN"),
        }
    }
}

impl FromStr for SecretKind {
    type Err = UnknownSecretKind;

    fn from_str(value: &str) -> Result<Self, UnknownSecretKind> {
        Self::ALL
            .into_iter()
            .find(|kind| kind.as_str() == value)
            .ok_or_else(|| UnknownSecretKind(value.to_owned()))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("unknown secret kind {0:?}; known kinds: {known}", known = known_kinds())]
pub struct UnknownSecretKind(pub String);

fn known_kinds() -> String {
    SecretKind::ALL
        .iter()
        .map(|k| k.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Where a secret's value comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SecretSource {
    /// A file on ProxyBox, read when the secret is used; surrounding whitespace is ignored.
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
    fn kinds_round_trip_through_their_names() {
        for kind in SecretKind::ALL {
            assert_eq!(kind.as_str().parse::<SecretKind>(), Ok(kind));
        }
        let error = "aws".parse::<SecretKind>().unwrap_err();
        assert_eq!(
            error.to_string(),
            "unknown secret kind \"aws\"; known kinds: opaque, github-token"
        );
        assert_eq!(SecretKind::GithubToken.default_env(), Some("GITHUB_TOKEN"));
        assert_eq!(SecretKind::Opaque.default_env(), None);
    }
}
