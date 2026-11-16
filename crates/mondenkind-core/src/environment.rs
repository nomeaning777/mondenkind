//! Isolated environments: where agents run.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

use ipnet::IpNet;

use crate::{EnvironmentId, GroupId, PermissionSetId, Principal};

/// An environment whose only way out is mondenkind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IsolatedEnvironment {
    pub id: EnvironmentId,
    /// Address ranges the environment uses on the isolated network.
    ///
    /// Requests from these addresses are attributed to the environment, and inbound access
    /// reaches it there. Ranges of different environments must not overlap.
    pub addresses: BTreeSet<IpNet>,
    /// The principal whose resources the environment uses and who approves its permission
    /// requests: the user, or any member of the group.
    pub owner: Principal,
    /// Groups whose resources the environment may use in addition to the owner's, as the
    /// environment itself names them. The groups its owner and these draw on in turn come on
    /// top: the policy knows them ([`Policy::groups`](crate::Policy::groups)).
    ///
    /// Permission requests are still sent to the owner, not to these groups.
    pub additional_groups: BTreeSet<GroupId>,
    /// Sets chosen for this environment alone, among those its owner may choose from
    /// (`selectable_permission_sets`); bound to the owner.
    pub permission_sets: Vec<PermissionSetId>,
    /// The ports the environment opens to other environments, each with the address inside
    /// it that a connection is led to, which lies within `addresses`. Another environment
    /// gets there through the proxy, and only with a grant for this environment and the
    /// port ([`EnvironmentAccess`](crate::EnvironmentAccess)): opening a port says what may
    /// be reached, the grant says by whom.
    pub serve: BTreeMap<u16, SocketAddr>,
}

impl IsolatedEnvironment {
    pub fn new(id: EnvironmentId, owner: Principal) -> Self {
        Self {
            id,
            addresses: BTreeSet::new(),
            owner,
            additional_groups: BTreeSet::new(),
            permission_sets: Vec::new(),
            serve: BTreeMap::new(),
        }
    }

    /// The principals the environment names: the owner first, then its additional groups. A
    /// group listed as both owner and additional group is yielded once. Whose resources the
    /// environment may use is more than these where a principal draws on groups of its own:
    /// ask the policy ([`Policy::principals`](crate::Policy::principals)).
    pub fn named_principals(&self) -> impl Iterator<Item = Principal> + '_ {
        let owner = &self.owner;
        std::iter::once(owner.clone()).chain(
            self.additional_groups
                .iter()
                .filter(move |group| !matches!(owner, Principal::Group(g) if g == *group))
                .cloned()
                .map(Principal::Group),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::UserId;

    fn env(owner: Principal, groups: &[&str]) -> IsolatedEnvironment {
        let mut env = IsolatedEnvironment::new(EnvironmentId::new("dev").unwrap(), owner);
        env.additional_groups = groups.iter().map(|g| GroupId::new(*g).unwrap()).collect();
        env
    }

    fn user(name: &str) -> Principal {
        Principal::User(UserId::new(name).unwrap())
    }

    fn group(name: &str) -> Principal {
        Principal::Group(GroupId::new(name).unwrap())
    }

    #[test]
    fn named_principals_start_with_the_owner() {
        let env = env(user("alice"), &["platform", "infra"]);
        let principals: Vec<_> = env.named_principals().collect();
        assert_eq!(
            principals,
            vec![user("alice"), group("infra"), group("platform")]
        );
    }

    #[test]
    fn named_principals_do_not_repeat_an_owner_group() {
        let env = env(group("platform"), &["platform", "infra"]);
        let principals: Vec<_> = env.named_principals().collect();
        assert_eq!(principals, vec![group("platform"), group("infra")]);
    }

    #[test]
    fn a_user_owner_and_a_group_of_the_same_name_are_both_kept() {
        let env = env(user("ops"), &["ops"]);
        let principals: Vec<_> = env.named_principals().collect();
        assert_eq!(principals, vec![user("ops"), group("ops")]);
    }
}
