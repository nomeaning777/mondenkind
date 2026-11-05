//! Owners of environments and resources.

use crate::{GroupId, UserId};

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

#[cfg(test)]
mod tests {
    use super::*;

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
