//! Owners of environments and resources.

use std::str::FromStr;

use crate::{GroupId, IdError, UserId};

/// A user or a group.
///
/// Principals own isolated environments and resources, and approve permission requests made by
/// the environments they own.
#[derive(
    Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, derive_more::Display, derive_more::From,
)]
pub enum Principal {
    #[display("user:{_0}")]
    User(UserId),
    #[display("group:{_0}")]
    Group(GroupId),
}

/// Why text is not a principal.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PrincipalError {
    #[error("a principal is written \"user:<name>\" or \"group:<name>\"")]
    Form,
    #[error("{0}")]
    Id(#[from] IdError),
}

impl FromStr for Principal {
    type Err = PrincipalError;

    /// Parses the form [`Principal`] displays as: `user:<name>` or `group:<name>`.
    fn from_str(value: &str) -> Result<Self, PrincipalError> {
        let (kind, name) = value.split_once(':').ok_or(PrincipalError::Form)?;
        match kind {
            "user" => Ok(Principal::User(UserId::new(name)?)),
            "group" => Ok(Principal::Group(GroupId::new(name)?)),
            _ => Err(PrincipalError::Form),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_what_it_displays() {
        for text in ["user:alice", "group:platform"] {
            let principal: Principal = text.parse().unwrap();
            assert_eq!(principal.to_string(), text);
        }
        assert_eq!("alice".parse::<Principal>(), Err(PrincipalError::Form));
        assert_eq!("team:x".parse::<Principal>(), Err(PrincipalError::Form));
        assert!(matches!(
            "user:Alice".parse::<Principal>(),
            Err(PrincipalError::Id(_))
        ));
    }

    #[test]
    fn displays_kind_and_id() {
        let user = Principal::from(UserId::new("alice").unwrap());
        let group = Principal::from(GroupId::new("platform").unwrap());
        assert_eq!(user.to_string(), "user:alice");
        assert_eq!(group.to_string(), "group:platform");
    }

    #[test]
    fn user_and_group_with_the_same_name_are_different() {
        let user = Principal::User(UserId::new("ops").unwrap());
        let group = Principal::Group(GroupId::new("ops").unwrap());
        assert_ne!(user, group);
    }
}
