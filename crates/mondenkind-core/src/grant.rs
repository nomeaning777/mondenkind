//! Grants: permissions together with where they came from.

use jiff::Timestamp;

use crate::{Permission, PermissionSetId, Principal, RequestId, UserId};

/// How a permission was granted to an environment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Provenance {
    /// Declared in a permission set of the configuration, bound to a principal of the
    /// environment.
    Static {
        permission_set: PermissionSetId,
        /// The owner, or the group the environment draws on, through which it received the
        /// set.
        principal: Principal,
    },
    /// Granted by a user who approved a request made from the environment.
    Approved {
        request: RequestId,
        approver: UserId,
        approved_at: Timestamp,
        /// The grant stops applying at this instant. `None` means it does not expire.
        expires_at: Option<Timestamp>,
        /// The permission set the request named, if the permission came from one.
        permission_set: Option<PermissionSetId>,
    },
}

/// A [`Permission`] that applies to an environment, with its [`Provenance`].
///
/// The permission decides what is allowed; the provenance decides until when, and what to record
/// in audit logs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    pub permission: Permission,
    pub provenance: Provenance,
}

impl Grant {
    /// Whether the grant applies at `now`.
    ///
    /// The instant is passed in rather than read from the clock so that evaluation stays a pure
    /// function.
    pub fn is_active_at(&self, now: Timestamp) -> bool {
        match &self.provenance {
            Provenance::Static { .. } => true,
            Provenance::Approved { expires_at, .. } => expires_at.is_none_or(|expiry| now < expiry),
        }
    }

    /// Whether the definitions say what the permission is: it is a set's, held, or approved
    /// when the set was asked for, and the set's as the definitions have it now. A permission
    /// asked for by itself is the environment's own words, whoever approved it.
    pub fn is_declared(&self) -> bool {
        match &self.provenance {
            Provenance::Static { .. } => true,
            Provenance::Approved { permission_set, .. } => permission_set.is_some(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DomainMatcher, DomainName};

    fn permission() -> Permission {
        Permission::domain(DomainMatcher::Exact(
            DomainName::parse("example.com").unwrap(),
        ))
    }

    fn at(value: &str) -> Timestamp {
        value.parse().unwrap()
    }

    fn approved(expires_at: Option<Timestamp>) -> Grant {
        Grant {
            permission: permission(),
            provenance: Provenance::Approved {
                request: RequestId::new("r1").unwrap(),
                approver: UserId::new("alice").unwrap(),
                approved_at: at("2026-11-05T10:00:00Z"),
                expires_at,
                permission_set: None,
            },
        }
    }

    #[test]
    fn static_grants_never_expire() {
        let grant = Grant {
            permission: permission(),
            provenance: Provenance::Static {
                permission_set: PermissionSetId::new("nodejs").unwrap(),
                principal: Principal::User(UserId::new("alice").unwrap()),
            },
        };
        assert!(grant.is_active_at(at("2026-11-05T10:00:00Z")));
        assert!(grant.is_active_at(at("2099-01-01T00:00:00Z")));
    }

    #[test]
    fn a_grant_is_declared_when_a_set_of_the_definitions_gives_it() {
        let held = Grant {
            permission: permission(),
            provenance: Provenance::Static {
                permission_set: PermissionSetId::new("nodejs").unwrap(),
                principal: Principal::User(UserId::new("alice").unwrap()),
            },
        };
        assert!(held.is_declared());
        assert!(!approved(None).is_declared());
        let mut of_a_set = approved(None);
        let Provenance::Approved { permission_set, .. } = &mut of_a_set.provenance else {
            unreachable!()
        };
        *permission_set = Some(PermissionSetId::new("nodejs").unwrap());
        assert!(of_a_set.is_declared());
    }

    #[test]
    fn approved_grants_without_expiry_never_expire() {
        assert!(approved(None).is_active_at(at("2099-01-01T00:00:00Z")));
    }

    #[test]
    fn approved_grants_expire_at_the_given_instant() {
        let grant = approved(Some(at("2026-11-05T11:00:00Z")));
        assert!(grant.is_active_at(at("2026-11-05T10:59:59Z")));
        assert!(!grant.is_active_at(at("2026-11-05T11:00:00Z")));
        assert!(!grant.is_active_at(at("2026-11-05T12:00:00Z")));
    }
}
