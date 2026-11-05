//! Permission sets: reusable templates of permissions.

use jiff::SignedDuration;

use crate::{Grant, Permission, PermissionSetId, Principal, Provenance};

/// A named list of permissions declared in the configuration.
///
/// A permission set is a template: it belongs to no principal until it is [bound](Self::bind) to
/// one. Binding turns the template into [`Grant`]s, and is where permissions that refer to the
/// principal's own resources will be resolved once such kinds exist.
///
/// Sets are granted to principals statically, or requested by their environments and approved
/// for a limited time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PermissionSet {
    pub id: PermissionSetId,
    /// Shown to the people who approve requests for this set.
    pub description: String,
    /// Longest time an approval of this set may last. `None` allows approvals that never expire.
    pub max_request_duration: Option<SignedDuration>,
    pub permissions: Vec<Permission>,
}

impl PermissionSet {
    pub fn new(id: PermissionSetId, permissions: Vec<Permission>) -> Self {
        Self {
            id,
            description: String::new(),
            max_request_duration: None,
            permissions,
        }
    }

    /// Instantiates the template for `principal`.
    ///
    /// Each permission becomes a static grant recording this set and the principal.
    pub fn bind(&self, principal: Principal) -> impl Iterator<Item = Grant> + '_ {
        self.permissions.iter().map(move |permission| Grant {
            permission: permission.clone(),
            provenance: Provenance::Static {
                permission_set: self.id.clone(),
                principal: principal.clone(),
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DomainMatcher, DomainName, UserId};

    fn domain(matcher: DomainMatcher) -> Permission {
        Permission::Domain(matcher)
    }

    fn name(value: &str) -> DomainName {
        DomainName::parse(value).unwrap()
    }

    #[test]
    fn new_sets_have_no_description_and_no_limit() {
        let set = PermissionSet::new(PermissionSetId::new("nodejs").unwrap(), Vec::new());
        assert_eq!(set.description, "");
        assert_eq!(set.max_request_duration, None);
    }

    #[test]
    fn binding_stamps_every_permission_with_the_set_and_principal() {
        let set = PermissionSet::new(
            PermissionSetId::new("nodejs").unwrap(),
            vec![
                domain(DomainMatcher::Suffix(name("npmjs.org"))),
                domain(DomainMatcher::Exact(name("nodejs.org"))),
            ],
        );
        let alice = Principal::User(UserId::new("alice").unwrap());

        let grants: Vec<_> = set.bind(alice.clone()).collect();

        assert_eq!(grants.len(), 2);
        assert_eq!(grants[0].permission, set.permissions[0]);
        assert_eq!(grants[1].permission, set.permissions[1]);
        for grant in &grants {
            assert_eq!(
                grant.provenance,
                Provenance::Static {
                    permission_set: set.id.clone(),
                    principal: alice.clone(),
                }
            );
        }
    }

    #[test]
    fn binding_an_empty_set_yields_nothing() {
        let set = PermissionSet::new(PermissionSetId::new("empty").unwrap(), Vec::new());
        let alice = Principal::User(UserId::new("alice").unwrap());
        assert_eq!(set.bind(alice).count(), 0);
    }
}
