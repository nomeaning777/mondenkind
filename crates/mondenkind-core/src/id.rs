//! Identifiers of the entities managed by mondenkind.
//!
//! Identifiers are human readable names chosen in the configuration. They appear in logs and in
//! permission requests sent to humans, so they are restricted to a small, unambiguous alphabet.

use std::str::FromStr;

/// Longest identifier accepted, in bytes.
pub const MAX_ID_LEN: usize = 64;

/// Reason an identifier was rejected.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum IdError {
    #[error("identifier is empty")]
    Empty,
    #[error("identifier is {len} bytes long, limit is {MAX_ID_LEN}")]
    TooLong { len: usize },
    /// The identifier contains a character outside `[a-z0-9-]`.
    #[error(
        "identifier contains {ch:?} at position {position}; only lowercase ASCII letters, digits and '-' are allowed"
    )]
    InvalidChar { position: usize, ch: char },
    /// The identifier starts or ends with `-`.
    #[error("identifier must not start or end with '-'")]
    LeadingOrTrailingHyphen,
}

/// Checks that `value` is a valid identifier.
fn validate(value: &str) -> Result<(), IdError> {
    if value.is_empty() {
        return Err(IdError::Empty);
    }
    if value.len() > MAX_ID_LEN {
        return Err(IdError::TooLong { len: value.len() });
    }
    if let Some((position, ch)) = value
        .char_indices()
        .find(|(_, ch)| !matches!(ch, 'a'..='z' | '0'..='9' | '-'))
    {
        return Err(IdError::InvalidChar { position, ch });
    }
    if value.starts_with('-') || value.ends_with('-') {
        return Err(IdError::LeadingOrTrailingHyphen);
    }
    Ok(())
}

/// The prefix of the permission sets ProxyBox brings itself (`builtin:rust`), which no set of
/// the definitions' own can have.
pub const BUILTIN_PREFIX: &str = "builtin:";

/// Checks a permission set's name: an identifier, or one after [`BUILTIN_PREFIX`].
fn validate_set(value: &str) -> Result<(), IdError> {
    match value.strip_prefix(BUILTIN_PREFIX) {
        Some(name) => {
            if value.len() > MAX_ID_LEN {
                return Err(IdError::TooLong { len: value.len() });
            }
            validate(name)
        }
        None => validate(value),
    }
}

/// Defines a newtype around `String` whose values are validated by [`validate`], or by the
/// function named after the type.
macro_rules! id_type {
    ($(#[$meta:meta])* $name:ident) => {
        id_type! { $(#[$meta])* $name, validate }
    };
    ($(#[$meta:meta])* $name:ident, $validate:path) => {
        $(#[$meta])*
        #[derive(
            Clone,
            Debug,
            PartialEq,
            Eq,
            Hash,
            PartialOrd,
            Ord,
            derive_more::AsRef,
            derive_more::Display,
        )]
        #[as_ref(str)]
        pub struct $name(String);

        impl $name {
            /// Creates an identifier, rejecting values outside `[a-z0-9-]` that start or end
            /// with `-`, are empty, or are longer than [`MAX_ID_LEN`] bytes.
            pub fn new(value: impl Into<String>) -> Result<Self, IdError> {
                let value = value.into();
                $validate(&value)?;
                Ok(Self(value))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl FromStr for $name {
            type Err = IdError;

            fn from_str(value: &str) -> Result<Self, IdError> {
                Self::new(value)
            }
        }

        impl TryFrom<String> for $name {
            type Error = IdError;

            fn try_from(value: String) -> Result<Self, IdError> {
                Self::new(value)
            }
        }
    };
}

id_type! {
    /// Identifies an isolated environment.
    ///
    /// The value is opaque: it is a name from the configuration today and may become something
    /// else later.
    EnvironmentId
}

id_type! {
    /// Identifies a human user.
    UserId
}

id_type! {
    /// A role an environment may take towards GCP: a claim in the tokens ProxyBox issues,
    /// which the workload identity pool maps to what the role may do there.
    GcpRole
}

id_type! {
    /// Names a secret within the principal that owns it.
    SecretName
}

/// What the name of every temporary secret begins with, and no other secret's: one an
/// environment declares in a request and its owner fills in
/// ([`crate::RequestedItem::TemporarySecret`]). The definitions, the secrets owners store,
/// the sets and the requests for a secret leave such names alone, so that a temporary secret
/// is never another secret, and reaches no environment but the one that declared it.
pub const TEMPORARY_SECRET_PREFIX: &str = "temporary-";

impl SecretName {
    /// Whether the name is a temporary secret's ([`TEMPORARY_SECRET_PREFIX`]).
    pub fn is_temporary(&self) -> bool {
        self.0.starts_with(TEMPORARY_SECRET_PREFIX)
    }
}

id_type! {
    /// Identifies a group of users.
    GroupId
}

id_type! {
    /// Identifies a permission set declared in the configuration, or one ProxyBox brings
    /// itself (`builtin:rust`).
    PermissionSetId, validate_set
}

impl PermissionSetId {
    /// Whether ProxyBox brings the set itself.
    pub fn is_builtin(&self) -> bool {
        self.0.starts_with(BUILTIN_PREFIX)
    }
}

id_type! {
    /// Identifies a permission request. Assigned by mondenkind, not chosen by the requester.
    RequestId
}

id_type! {
    /// Identifies an MCP server declared in the definitions.
    McpServerId
}

id_type! {
    /// Names a request rule of the definitions (`[[request_rules]]`): a check that requests
    /// to some hosts get, beyond what the grants allow ([`crate::RequestRule`]).
    RequestRuleName
}

id_type! {
    /// Names an egress: a way out to the internet, through a Tailscale exit node, that
    /// ProxyBox's configuration declares (`[tailscale.egress.<name>]`). Sets give its use
    /// ([`crate::Permission::Egress`]); the configuration says where it leads.
    EgressName
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn temporary_secrets_are_known_by_their_prefix() {
        assert!(SecretName::new("temporary-pulumi").unwrap().is_temporary());
        for name in ["pulumi", "temporary", "my-temporary-token", "temporaryx"] {
            assert!(!SecretName::new(name).unwrap().is_temporary(), "{name}");
        }
    }

    #[test]
    fn permission_sets_may_be_builtin_and_nothing_else_may() {
        let set = PermissionSetId::new("builtin:rust").unwrap();
        assert!(set.is_builtin());
        assert!(!PermissionSetId::new("rust").unwrap().is_builtin());
        for bad in [
            "builtin:",
            "builtin:Rust",
            "other:rust",
            "builtin:builtin:rust",
            ":rust",
        ] {
            assert!(PermissionSetId::new(bad).is_err(), "{bad}");
        }
        assert!(UserId::new("builtin:alice").is_err());
        assert!(PermissionSetId::new(format!("builtin:{}", "a".repeat(60))).is_err());
    }

    #[test]
    fn accepts_lowercase_alphanumerics_and_hyphens() {
        for value in ["a", "dev-alice", "ci-runner-01", "0", "a-b-c"] {
            let id = EnvironmentId::new(value).unwrap();
            assert_eq!(id.as_str(), value);
            assert_eq!(id.to_string(), value);
            assert_eq!(value.parse::<EnvironmentId>().unwrap(), id);
        }
    }

    #[test]
    fn every_id_type_is_validated() {
        assert!(UserId::new("alice").is_ok());
        assert_eq!(
            UserId::new("Alice").unwrap_err(),
            IdError::InvalidChar {
                position: 0,
                ch: 'A'
            }
        );
        assert!(GroupId::new("platform").is_ok());
        assert_eq!(GroupId::new("").unwrap_err(), IdError::Empty);
    }

    #[test]
    fn accepts_the_maximum_length() {
        let value = "a".repeat(MAX_ID_LEN);
        assert!(EnvironmentId::new(value).is_ok());
    }

    #[test]
    fn rejects_empty() {
        assert_eq!(EnvironmentId::new(""), Err(IdError::Empty));
    }

    #[test]
    fn rejects_too_long() {
        let value = "a".repeat(MAX_ID_LEN + 1);
        assert_eq!(
            EnvironmentId::new(value),
            Err(IdError::TooLong {
                len: MAX_ID_LEN + 1
            })
        );
    }

    #[test]
    fn rejects_characters_outside_the_alphabet() {
        assert_eq!(
            EnvironmentId::new("Dev"),
            Err(IdError::InvalidChar {
                position: 0,
                ch: 'D'
            })
        );
        assert_eq!(
            EnvironmentId::new("dev_alice"),
            Err(IdError::InvalidChar {
                position: 3,
                ch: '_'
            })
        );
        assert_eq!(
            EnvironmentId::new("dev alice"),
            Err(IdError::InvalidChar {
                position: 3,
                ch: ' '
            })
        );
        assert_eq!(
            EnvironmentId::new("dev.alice"),
            Err(IdError::InvalidChar {
                position: 3,
                ch: '.'
            })
        );
        assert_eq!(
            EnvironmentId::new("dév"),
            Err(IdError::InvalidChar {
                position: 1,
                ch: 'é'
            })
        );
    }

    #[test]
    fn rejects_leading_or_trailing_hyphen() {
        assert_eq!(
            EnvironmentId::new("-dev"),
            Err(IdError::LeadingOrTrailingHyphen)
        );
        assert_eq!(
            EnvironmentId::new("dev-"),
            Err(IdError::LeadingOrTrailingHyphen)
        );
        assert_eq!(
            EnvironmentId::new("-"),
            Err(IdError::LeadingOrTrailingHyphen)
        );
    }
}
