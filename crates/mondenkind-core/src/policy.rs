//! The policy: every environment, permission set and grant, and the questions asked of them.

use std::collections::BTreeMap;
use std::net::IpAddr;

use ipnet::IpNet;
use jiff::Timestamp;

use crate::{
    DomainName, EnvironmentId, Grant, IsolatedEnvironment, PermissionSet, PermissionSetId,
    Principal,
};

/// Reason a [`Policy`] could not be built or changed.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    #[error("permission set {0} is declared more than once")]
    DuplicatePermissionSet(PermissionSetId),
    #[error("environment {0} is declared more than once")]
    DuplicateEnvironment(EnvironmentId),
    #[error("{principal} is attached to unknown permission set {permission_set}")]
    UnknownPermissionSet {
        principal: Principal,
        permission_set: PermissionSetId,
    },
    #[error("unknown environment {0}")]
    UnknownEnvironment(EnvironmentId),
    #[error(
        "address range {range} of environment {environment} overlaps {other_range} of environment {other}"
    )]
    OverlappingAddresses {
        environment: EnvironmentId,
        range: IpNet,
        other: EnvironmentId,
        other_range: IpNet,
    },
}

/// Why a request was denied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DenyReason {
    /// The environment is not declared in the policy.
    UnknownEnvironment,
    /// No active grant of the environment covers the request.
    NoMatchingGrant,
}

/// The answer to a question asked of a [`Policy`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Allowed because of this grant.
    Allow(Grant),
    Deny(DenyReason),
}

impl Decision {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow(_))
    }
}

/// Everything mondenkind knows about who may do what.
///
/// Static parts come from the configuration and are validated by [`Policy::new`]. Grants approved
/// at run time are added with [`Policy::add_approved_grant`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Policy {
    permission_sets: BTreeMap<PermissionSetId, PermissionSet>,
    /// Permission sets each principal uses. Environments inherit them from their principals.
    attachments: BTreeMap<Principal, Vec<PermissionSetId>>,
    environments: BTreeMap<EnvironmentId, IsolatedEnvironment>,
    approved: BTreeMap<EnvironmentId, Vec<Grant>>,
}

impl Policy {
    /// Builds a policy, rejecting duplicate identifiers and attachments to unknown permission
    /// sets.
    pub fn new(
        permission_sets: Vec<PermissionSet>,
        attachments: BTreeMap<Principal, Vec<PermissionSetId>>,
        environments: Vec<IsolatedEnvironment>,
    ) -> Result<Self, PolicyError> {
        let mut policy = Self::default();
        for set in permission_sets {
            if policy.permission_sets.contains_key(&set.id) {
                return Err(PolicyError::DuplicatePermissionSet(set.id));
            }
            policy.permission_sets.insert(set.id.clone(), set);
        }
        for (principal, sets) in &attachments {
            if let Some(unknown) = sets
                .iter()
                .find(|id| !policy.permission_sets.contains_key(*id))
            {
                return Err(PolicyError::UnknownPermissionSet {
                    principal: principal.clone(),
                    permission_set: unknown.clone(),
                });
            }
        }
        policy.attachments = attachments;
        for environment in environments {
            if policy.environments.contains_key(&environment.id) {
                return Err(PolicyError::DuplicateEnvironment(environment.id));
            }
            if let Some(error) = policy.find_overlap(&environment) {
                return Err(error);
            }
            policy
                .environments
                .insert(environment.id.clone(), environment);
        }
        Ok(policy)
    }

    /// Finds an address range of an already registered environment that overlaps one of
    /// `candidate`.
    fn find_overlap(&self, candidate: &IsolatedEnvironment) -> Option<PolicyError> {
        self.environments.values().find_map(|other| {
            candidate.addresses.iter().find_map(|range| {
                other
                    .addresses
                    .iter()
                    .find(|other_range| range.contains(*other_range) || other_range.contains(range))
                    .map(|other_range| PolicyError::OverlappingAddresses {
                        environment: candidate.id.clone(),
                        range: *range,
                        other: other.id.clone(),
                        other_range: *other_range,
                    })
            })
        })
    }

    pub fn environment(&self, id: &EnvironmentId) -> Option<&IsolatedEnvironment> {
        self.environments.get(id)
    }

    /// The environment whose address ranges include `address`, if any.
    pub fn identify(&self, address: IpAddr) -> Option<&IsolatedEnvironment> {
        self.environments.values().find(|environment| {
            environment
                .addresses
                .iter()
                .any(|range| range.contains(&address))
        })
    }

    /// Records a grant approved for `environment`.
    pub fn add_approved_grant(
        &mut self,
        environment: &EnvironmentId,
        grant: Grant,
    ) -> Result<(), PolicyError> {
        if !self.environments.contains_key(environment) {
            return Err(PolicyError::UnknownEnvironment(environment.clone()));
        }
        self.approved
            .entry(environment.clone())
            .or_default()
            .push(grant);
        Ok(())
    }

    /// Every grant that applies to `environment` at `now`: the permission sets of its owner,
    /// then those of its additional groups, then the approved grants that have not expired.
    pub fn effective_grants<'a>(
        &'a self,
        environment: &'a IsolatedEnvironment,
        now: Timestamp,
    ) -> impl Iterator<Item = Grant> + 'a {
        let from_sets = environment.principals().flat_map(move |principal| {
            self.attachments
                .get(&principal)
                .into_iter()
                .flatten()
                .filter_map(|id| self.permission_sets.get(id))
                .flat_map(move |set| set.bind(principal.clone()))
        });
        let approved = self
            .approved
            .get(&environment.id)
            .into_iter()
            .flatten()
            .cloned();
        from_sets
            .chain(approved)
            .filter(move |grant| grant.is_active_at(now))
    }

    /// Whether `environment` may resolve and reach `name` at `now`.
    pub fn check_domain(
        &self,
        environment: &EnvironmentId,
        name: &DomainName,
        now: Timestamp,
    ) -> Decision {
        let Some(environment) = self.environment(environment) else {
            return Decision::Deny(DenyReason::UnknownEnvironment);
        };
        self.effective_grants(environment, now)
            .find(|grant| grant.permission.covers_domain(name))
            .map_or(Decision::Deny(DenyReason::NoMatchingGrant), Decision::Allow)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DomainMatcher, GroupId, Permission, Provenance, UserId};

    fn now() -> Timestamp {
        "2026-11-05T12:00:00Z".parse().unwrap()
    }

    fn at(value: &str) -> Timestamp {
        value.parse().unwrap()
    }

    fn name(value: &str) -> DomainName {
        DomainName::parse(value).unwrap()
    }

    fn user(value: &str) -> Principal {
        Principal::User(UserId::new(value).unwrap())
    }

    fn group(value: &str) -> Principal {
        Principal::Group(GroupId::new(value).unwrap())
    }

    fn set_id(value: &str) -> PermissionSetId {
        PermissionSetId::new(value).unwrap()
    }

    fn env_id(value: &str) -> EnvironmentId {
        EnvironmentId::new(value).unwrap()
    }

    fn suffix_set(id: &str, domains: &[&str]) -> PermissionSet {
        PermissionSet::new(
            set_id(id),
            domains
                .iter()
                .map(|d| Permission::Domain(DomainMatcher::Suffix(name(d))))
                .collect(),
        )
    }

    fn environment(id: &str, owner: Principal, groups: &[&str]) -> IsolatedEnvironment {
        let mut env = IsolatedEnvironment::new(env_id(id), owner);
        env.additional_groups = groups.iter().map(|g| GroupId::new(*g).unwrap()).collect();
        env
    }

    fn addressed(id: &str, ranges: &[&str]) -> IsolatedEnvironment {
        let mut env = environment(id, user("alice"), &[]);
        env.addresses = ranges.iter().map(|r| r.parse().unwrap()).collect();
        env
    }

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    /// alice uses `nodejs`; group `infra` uses `cloud`; `dev` is alice's, `shared` is infra's,
    /// `dev-plus` is alice's with infra added.
    fn policy() -> Policy {
        Policy::new(
            vec![
                suffix_set("nodejs", &["npmjs.org", "nodejs.org"]),
                suffix_set("cloud", &["amazonaws.com"]),
            ],
            BTreeMap::from([
                (user("alice"), vec![set_id("nodejs")]),
                (group("infra"), vec![set_id("cloud")]),
            ]),
            vec![
                environment("dev", user("alice"), &[]),
                environment("shared", group("infra"), &[]),
                environment("dev-plus", user("alice"), &["infra"]),
            ],
        )
        .unwrap()
    }

    #[test]
    fn owner_permission_sets_allow_their_domains() {
        let policy = policy();
        let decision = policy.check_domain(&env_id("dev"), &name("registry.npmjs.org"), now());
        match decision {
            Decision::Allow(grant) => assert_eq!(
                grant.provenance,
                Provenance::Static {
                    permission_set: set_id("nodejs"),
                    principal: user("alice"),
                }
            ),
            other => panic!("expected allow, got {other:?}"),
        }
    }

    #[test]
    fn domains_outside_every_grant_are_denied() {
        let policy = policy();
        assert_eq!(
            policy.check_domain(&env_id("dev"), &name("example.com"), now()),
            Decision::Deny(DenyReason::NoMatchingGrant)
        );
    }

    #[test]
    fn environments_do_not_see_other_principals_sets() {
        let policy = policy();
        assert!(
            !policy
                .check_domain(&env_id("dev"), &name("s3.amazonaws.com"), now())
                .is_allowed()
        );
        assert!(
            !policy
                .check_domain(&env_id("shared"), &name("npmjs.org"), now())
                .is_allowed()
        );
    }

    #[test]
    fn additional_groups_contribute_their_sets() {
        let policy = policy();
        let decision = policy.check_domain(&env_id("dev-plus"), &name("s3.amazonaws.com"), now());
        match decision {
            Decision::Allow(grant) => assert_eq!(
                grant.provenance,
                Provenance::Static {
                    permission_set: set_id("cloud"),
                    principal: group("infra"),
                }
            ),
            other => panic!("expected allow, got {other:?}"),
        }
        assert!(
            policy
                .check_domain(&env_id("dev-plus"), &name("npmjs.org"), now())
                .is_allowed()
        );
    }

    #[test]
    fn effective_grants_list_owner_then_groups_then_approved() {
        let mut policy = policy();
        let approved = Grant {
            permission: Permission::Domain(DomainMatcher::Exact(name("example.com"))),
            provenance: Provenance::Approved {
                approver: UserId::new("alice").unwrap(),
                approved_at: now(),
                expires_at: None,
            },
        };
        policy
            .add_approved_grant(&env_id("dev-plus"), approved.clone())
            .unwrap();

        let env = policy.environment(&env_id("dev-plus")).unwrap();
        let sets: Vec<_> = policy
            .effective_grants(env, now())
            .map(|grant| match grant.provenance {
                Provenance::Static { permission_set, .. } => permission_set.to_string(),
                Provenance::Approved { .. } => "approved".to_owned(),
            })
            .collect();
        assert_eq!(sets, vec!["nodejs", "nodejs", "cloud", "approved"]);
    }

    #[test]
    fn approved_grants_apply_until_they_expire() {
        let mut policy = policy();
        let grant = Grant {
            permission: Permission::Domain(DomainMatcher::Exact(name("example.com"))),
            provenance: Provenance::Approved {
                approver: UserId::new("alice").unwrap(),
                approved_at: now(),
                expires_at: Some(at("2026-11-05T13:00:00Z")),
            },
        };
        policy
            .add_approved_grant(&env_id("dev"), grant.clone())
            .unwrap();

        assert_eq!(
            policy.check_domain(&env_id("dev"), &name("example.com"), now()),
            Decision::Allow(grant)
        );
        assert_eq!(
            policy.check_domain(
                &env_id("dev"),
                &name("example.com"),
                at("2026-11-05T13:00:00Z")
            ),
            Decision::Deny(DenyReason::NoMatchingGrant)
        );
        // Approved for one environment only.
        assert!(
            !policy
                .check_domain(&env_id("dev-plus"), &name("example.com"), now())
                .is_allowed()
        );
    }

    #[test]
    fn unknown_environments_are_denied() {
        let policy = policy();
        assert_eq!(
            policy.check_domain(&env_id("ghost"), &name("npmjs.org"), now()),
            Decision::Deny(DenyReason::UnknownEnvironment)
        );
    }

    #[test]
    fn approving_for_an_unknown_environment_fails() {
        let mut policy = policy();
        let grant = Grant {
            permission: Permission::Domain(DomainMatcher::Exact(name("example.com"))),
            provenance: Provenance::Approved {
                approver: UserId::new("alice").unwrap(),
                approved_at: now(),
                expires_at: None,
            },
        };
        assert_eq!(
            policy.add_approved_grant(&env_id("ghost"), grant),
            Err(PolicyError::UnknownEnvironment(env_id("ghost")))
        );
    }

    #[test]
    fn attachments_to_unknown_sets_are_rejected() {
        let error = Policy::new(
            vec![suffix_set("nodejs", &["npmjs.org"])],
            BTreeMap::from([(user("alice"), vec![set_id("nodejs"), set_id("rust")])]),
            Vec::new(),
        )
        .unwrap_err();
        assert_eq!(
            error,
            PolicyError::UnknownPermissionSet {
                principal: user("alice"),
                permission_set: set_id("rust"),
            }
        );
    }

    #[test]
    fn identify_finds_the_environment_by_address() {
        let policy = Policy::new(
            Vec::new(),
            BTreeMap::new(),
            vec![
                addressed("vm", &["10.0.0.5/32", "fd00::5/128"]),
                addressed("net", &["10.1.0.0/16"]),
                addressed("unaddressed", &[]),
            ],
        )
        .unwrap();

        assert_eq!(
            policy.identify(ip("10.0.0.5")).map(|e| &e.id),
            Some(&env_id("vm"))
        );
        assert_eq!(
            policy.identify(ip("fd00::5")).map(|e| &e.id),
            Some(&env_id("vm"))
        );
        assert_eq!(
            policy.identify(ip("10.1.200.1")).map(|e| &e.id),
            Some(&env_id("net"))
        );
        assert_eq!(policy.identify(ip("10.0.0.6")), None);
        assert_eq!(policy.identify(ip("10.2.0.1")), None);
        assert_eq!(policy.identify(ip("fd00::6")), None);
    }

    #[test]
    fn overlapping_ranges_of_different_environments_are_rejected() {
        for (a, b) in [
            ("10.0.0.0/24", "10.0.0.0/24"),
            ("10.0.0.0/24", "10.0.0.7/32"),
            ("10.0.0.7/32", "10.0.0.0/24"),
            ("10.0.0.0/8", "10.255.0.0/16"),
        ] {
            let error = Policy::new(
                Vec::new(),
                BTreeMap::new(),
                vec![addressed("first", &[a]), addressed("second", &[b])],
            )
            .unwrap_err();
            assert_eq!(
                error,
                PolicyError::OverlappingAddresses {
                    environment: env_id("second"),
                    range: b.parse().unwrap(),
                    other: env_id("first"),
                    other_range: a.parse().unwrap(),
                },
                "{a} vs {b}"
            );
        }
    }

    #[test]
    fn non_overlapping_and_same_environment_ranges_are_accepted() {
        Policy::new(
            Vec::new(),
            BTreeMap::new(),
            vec![
                addressed("first", &["10.0.0.0/24", "10.0.0.7/32", "fd00::/64"]),
                addressed("second", &["10.0.1.0/24", "fd01::/64"]),
                addressed("third", &["10.0.0.0/32"]),
            ],
        )
        .unwrap_err();
        Policy::new(
            Vec::new(),
            BTreeMap::new(),
            vec![
                addressed("first", &["10.0.0.0/24", "10.0.0.7/32", "fd00::/64"]),
                addressed("second", &["10.0.1.0/24", "fd01::/64"]),
            ],
        )
        .unwrap();
    }

    #[test]
    fn duplicate_identifiers_are_rejected() {
        let error = Policy::new(
            vec![suffix_set("nodejs", &[]), suffix_set("nodejs", &[])],
            BTreeMap::new(),
            Vec::new(),
        )
        .unwrap_err();
        assert_eq!(error, PolicyError::DuplicatePermissionSet(set_id("nodejs")));

        let error = Policy::new(
            Vec::new(),
            BTreeMap::new(),
            vec![
                environment("dev", user("alice"), &[]),
                environment("dev", user("bob"), &[]),
            ],
        )
        .unwrap_err();
        assert_eq!(error, PolicyError::DuplicateEnvironment(env_id("dev")));
    }
}
