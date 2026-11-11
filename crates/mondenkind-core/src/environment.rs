//! Isolated environments: where agents run.

use std::collections::BTreeSet;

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
    /// Groups whose resources the environment may use in addition to the owner's.
    ///
    /// Permission requests are still sent to the owner, not to these groups.
    pub additional_groups: BTreeSet<GroupId>,
    /// Sets chosen for this environment alone, among those its owner may choose from
    /// (`selectable_permission_sets`); bound to the owner.
    pub permission_sets: Vec<PermissionSetId>,
}

impl IsolatedEnvironment {
    pub fn new(id: EnvironmentId, owner: Principal) -> Self {
        Self {
            id,
            addresses: BTreeSet::new(),
            owner,
            additional_groups: BTreeSet::new(),
            permission_sets: Vec::new(),
        }
    }

    /// Every principal whose resources the environment may use: the owner first, then the
    /// additional groups. A group listed as both owner and additional group is yielded once.
    pub fn principals(&self) -> impl Iterator<Item = Principal> + '_ {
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
    fn principals_start_with_the_owner() {
        let env = env(user("alice"), &["platform", "infra"]);
        let principals: Vec<_> = env.principals().collect();
        assert_eq!(
            principals,
            vec![user("alice"), group("infra"), group("platform")]
        );
    }

    #[test]
    fn principals_do_not_repeat_an_owner_group() {
        let env = env(group("platform"), &["platform", "infra"]);
        let principals: Vec<_> = env.principals().collect();
        assert_eq!(principals, vec![group("platform"), group("infra")]);
    }

    #[test]
    fn a_user_owner_and_a_group_of_the_same_name_are_both_kept() {
        let env = env(user("ops"), &["ops"]);
        let principals: Vec<_> = env.principals().collect();
        assert_eq!(principals, vec![user("ops"), group("ops")]);
    }
}
