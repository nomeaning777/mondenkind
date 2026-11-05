//! Permissions: what an environment is allowed to do.

use crate::{DomainMatcher, DomainName};

/// One rule allowing something. mondenkind denies everything that no permission allows.
///
/// The enum is deliberately exhaustive: adding a kind must be a compile error in every component
/// that evaluates permissions, so that each one decides how the new kind applies to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Permission {
    /// Resolve the matching names and reach them over HTTP(S).
    Domain(DomainMatcher),
}

impl Permission {
    /// Whether this permission allows `name` to be resolved and reached.
    ///
    /// Every kind that implies network access to a name answers here, so that components which
    /// only see names, such as DNS, do not need to know about the other kinds.
    pub fn covers_domain(&self, name: &DomainName) -> bool {
        match self {
            Self::Domain(matcher) => matcher.matches(name),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(value: &str) -> DomainName {
        DomainName::parse(value).unwrap()
    }

    #[test]
    fn domain_permission_covers_matching_names() {
        let permission = Permission::Domain(DomainMatcher::Suffix(name("example.com")));
        assert!(permission.covers_domain(&name("example.com")));
        assert!(permission.covers_domain(&name("api.example.com")));
        assert!(!permission.covers_domain(&name("example.org")));
    }
}
