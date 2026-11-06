//! Secrets: credentials a principal owns and lends to its environments.
//!
//! A secret is identified by its owner and a name, as in `user:alice/github-token`. What it
//! is (a GitHub token, a cloud key) and where its value comes from are not the policy's
//! business; the policy only decides who may use which secret, and within what scope.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use crate::{IdError, Principal, PrincipalError, SecretName};

/// Identifies one secret: its owner's `name`. Displays as `user:alice/github-token`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SecretRef {
    pub owner: Principal,
    pub name: SecretName,
}

impl SecretRef {
    pub fn new(owner: Principal, name: SecretName) -> Self {
        Self { owner, name }
    }
}

impl fmt::Display for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.owner, self.name)
    }
}

/// Why text is not a secret reference.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SecretRefError {
    #[error("a secret is written \"user:<name>/<secret>\" or \"group:<name>/<secret>\"")]
    Form,
    #[error("owner: {0}")]
    Owner(#[from] PrincipalError),
    #[error("name: {0}")]
    Name(#[from] IdError),
}

impl FromStr for SecretRef {
    type Err = SecretRefError;

    fn from_str(value: &str) -> Result<Self, SecretRefError> {
        let (owner, name) = value.split_once('/').ok_or(SecretRefError::Form)?;
        Ok(Self {
            owner: owner.parse()?,
            name: SecretName::new(name)?,
        })
    }
}

/// How far a secret may be used, in terms its kind understands: for a GitHub App that might
/// be `repositories` and `permissions.contents`; for a plain token, nothing. Empty means the
/// whole secret. The policy carries scopes and compares them for equality; what they mean,
/// and whether one scope lies within another, is decided where the secret is produced.
pub type Scope = BTreeMap<String, String>;

/// A secret a permission set asks for, by name: the owner is filled in when the set is bound.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretParameter {
    pub name: SecretName,
    pub scope: Scope,
}

impl SecretParameter {
    pub fn new(name: SecretName) -> Self {
        Self {
            name,
            scope: Scope::new(),
        }
    }
}

/// A scope written for people: `{repositories=nomeaning777/tot, permissions.contents=read}`.
pub fn display_scope(scope: &Scope) -> String {
    if scope.is_empty() {
        return String::new();
    }
    let pairs: Vec<String> = scope.iter().map(|(k, v)| format!("{k}={v}")).collect();
    format!("{{{}}}", pairs.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{GroupId, UserId};

    #[test]
    fn references_round_trip_through_text() {
        let alice = SecretRef::new(
            Principal::User(UserId::new("alice").unwrap()),
            SecretName::new("github-token").unwrap(),
        );
        assert_eq!(alice.to_string(), "user:alice/github-token");
        assert_eq!("user:alice/github-token".parse::<SecretRef>(), Ok(alice));
        let infra = "group:infra/aws-key".parse::<SecretRef>().unwrap();
        assert_eq!(
            infra.owner,
            Principal::Group(GroupId::new("infra").unwrap())
        );
        assert_eq!(infra.name.as_str(), "aws-key");

        assert_eq!(
            "github-token".parse::<SecretRef>(),
            Err(SecretRefError::Form)
        );
        assert!(matches!(
            "alice/github-token".parse::<SecretRef>(),
            Err(SecretRefError::Owner(_))
        ));
        assert!(matches!(
            "user:alice/GitHub".parse::<SecretRef>(),
            Err(SecretRefError::Name(_))
        ));
    }

    #[test]
    fn scopes_display_as_pairs() {
        assert_eq!(display_scope(&Scope::new()), "");
        let scope = Scope::from([
            ("repositories".to_owned(), "nomeaning777/tot".to_owned()),
            ("permissions.contents".to_owned(), "read".to_owned()),
        ]);
        assert_eq!(
            display_scope(&scope),
            "{permissions.contents=read, repositories=nomeaning777/tot}"
        );
    }
}
