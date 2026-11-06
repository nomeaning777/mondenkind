//! The policy: every environment, permission set and grant, and the questions asked of them.

use std::collections::BTreeMap;
use std::net::IpAddr;

use ipnet::IpNet;
use jiff::{SignedDuration, Timestamp};

use crate::{
    DomainName, EnvironmentId, Grant, IsolatedEnvironment, PermissionRequest, PermissionSet,
    PermissionSetId, Principal, Provenance, RequestError, RequestId, RequestState, RequestedItem,
    UserId,
};

/// The permission sets a principal uses.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Attachment {
    /// Granted to the principal's environments without asking.
    pub granted: Vec<PermissionSetId>,
    /// Obtainable by the principal's environments through an approved request.
    pub requestable: Vec<PermissionSetId>,
}

/// Limits applied to permission requests. They come from the configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestLimits {
    /// A pending request that nobody decides within this time expires.
    pub pending_timeout: SignedDuration,
    /// Longest approval of a single permission proposed by the requester, which has no
    /// permission set to carry its own limit. `None` allows approvals without expiry.
    pub default_max_duration: Option<SignedDuration>,
}

impl Default for RequestLimits {
    fn default() -> Self {
        Self {
            pending_timeout: SignedDuration::from_hours(1),
            default_max_duration: None,
        }
    }
}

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
    /// An environment's owner, or one of its additional groups, is not a declared principal.
    #[error("environment {environment}: {principal} is not a declared user or group")]
    UnknownPrincipal {
        environment: EnvironmentId,
        principal: Principal,
    },
    #[error("unknown environment {0}")]
    UnknownEnvironment(EnvironmentId),
    #[error("request {0} already exists")]
    DuplicateRequest(RequestId),
    #[error("unknown request {0}")]
    UnknownRequest(RequestId),
    #[error(
        "request {request}: environment {environment} may not request permission set {permission_set}"
    )]
    NotRequestable {
        request: RequestId,
        environment: EnvironmentId,
        permission_set: PermissionSetId,
    },
    #[error("environment {0} has no approver yet (group owners are not supported)")]
    NoApprover(EnvironmentId),
    #[error("request {request}: {user} is not its approver")]
    NotAnApprover { request: RequestId, user: UserId },
    #[error(
        "request {request}: the approval must expire, and no later than {max:#} after approval"
    )]
    ApprovalTooLong {
        request: RequestId,
        max: SignedDuration,
    },
    #[error("request {0}: the expiry must be after the approval")]
    ExpiryNotAfterApproval(RequestId),
    #[error(transparent)]
    Request(#[from] RequestError),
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
/// Static parts come from the configuration and are validated by [`Policy::new`]. Permission
/// requests are submitted and decided at run time; approved requests contribute grants until they
/// expire or are revoked.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Policy {
    permission_sets: BTreeMap<PermissionSetId, PermissionSet>,
    /// Permission sets each principal uses. Environments inherit them from their principals.
    attachments: BTreeMap<Principal, Attachment>,
    environments: BTreeMap<EnvironmentId, IsolatedEnvironment>,
    requests: BTreeMap<RequestId, PermissionRequest>,
    limits: RequestLimits,
}

impl Policy {
    /// Builds a policy, rejecting duplicate identifiers and attachments to unknown permission
    /// sets.
    pub fn new(
        permission_sets: Vec<PermissionSet>,
        attachments: BTreeMap<Principal, Attachment>,
        environments: Vec<IsolatedEnvironment>,
    ) -> Result<Self, PolicyError> {
        let mut policy = Self::default();
        for set in permission_sets {
            if policy.permission_sets.contains_key(&set.id) {
                return Err(PolicyError::DuplicatePermissionSet(set.id));
            }
            policy.permission_sets.insert(set.id.clone(), set);
        }
        for (principal, attachment) in &attachments {
            if let Some(unknown) = attachment
                .granted
                .iter()
                .chain(&attachment.requestable)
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
            let unknown = environment
                .principals()
                .find(|principal| !policy.attachments.contains_key(principal));
            if let Some(principal) = unknown {
                return Err(PolicyError::UnknownPrincipal {
                    environment: environment.id,
                    principal,
                });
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

    pub fn permission_set(&self, id: &PermissionSetId) -> Option<&PermissionSet> {
        self.permission_sets.get(id)
    }

    /// Permission sets that `environment` may request, through any of its principals.
    pub fn requestable_sets<'a>(
        &'a self,
        environment: &'a IsolatedEnvironment,
    ) -> impl Iterator<Item = &'a PermissionSet> + 'a {
        environment.principals().flat_map(move |principal| {
            self.attachments
                .get(&principal)
                .into_iter()
                .flat_map(|attachment| &attachment.requestable)
                .filter_map(|id| self.permission_sets.get(id))
        })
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

    pub fn request_limits(&self) -> RequestLimits {
        self.limits
    }

    pub fn set_request_limits(&mut self, limits: RequestLimits) {
        self.limits = limits;
    }

    pub fn request(&self, id: &RequestId) -> Option<&PermissionRequest> {
        self.requests.get(id)
    }

    /// Every request, in id order.
    pub fn requests(&self) -> impl Iterator<Item = &PermissionRequest> + '_ {
        self.requests.values()
    }

    /// Requests made from `environment`, in id order.
    pub fn requests_of<'a>(
        &'a self,
        environment: &'a EnvironmentId,
    ) -> impl Iterator<Item = &'a PermissionRequest> + 'a {
        self.requests
            .values()
            .filter(move |request| request.environment == *environment)
    }

    /// The user who decides requests from `environment`: its owner.
    ///
    /// Group-owned environments have no approver until groups have members.
    pub fn approver<'a>(&self, environment: &'a IsolatedEnvironment) -> Option<&'a UserId> {
        match &environment.owner {
            Principal::User(user) => Some(user),
            Principal::Group(_) => None,
        }
    }

    /// Records a pending request after checking that its environment exists and that every
    /// permission set it names is requestable by that environment.
    /// Puts back a request recorded earlier, in whatever state it reached, without the checks
    /// of [`submit_request`](Self::submit_request): the definitions may have changed since it
    /// was submitted, and the record is kept as history either way. A request for an
    /// environment that no longer exists is inert; a set that no longer exists grants nothing.
    pub fn restore_request(&mut self, request: PermissionRequest) -> Result<(), PolicyError> {
        if self.requests.contains_key(&request.id) {
            return Err(PolicyError::DuplicateRequest(request.id));
        }
        self.requests.insert(request.id.clone(), request);
        Ok(())
    }

    pub fn submit_request(&mut self, request: PermissionRequest) -> Result<(), PolicyError> {
        if !request.is_pending() {
            return Err(RequestError::NotPending(request.id.clone()).into());
        }
        if self.requests.contains_key(&request.id) {
            return Err(PolicyError::DuplicateRequest(request.id));
        }
        let environment = self
            .environments
            .get(&request.environment)
            .ok_or_else(|| PolicyError::UnknownEnvironment(request.environment.clone()))?;
        for item in &request.items {
            if let RequestedItem::Set(id) = item
                && !self.requestable_sets(environment).any(|set| set.id == *id)
            {
                return Err(PolicyError::NotRequestable {
                    request: request.id,
                    environment: request.environment,
                    permission_set: id.clone(),
                });
            }
        }
        self.requests.insert(request.id.clone(), request);
        Ok(())
    }

    /// Longest time an approval of `request` may last: the shortest limit among its items.
    /// `None` means the approval may be permanent.
    pub fn max_approval_duration(&self, request: &PermissionRequest) -> Option<SignedDuration> {
        request
            .items
            .iter()
            .filter_map(|item| match item {
                RequestedItem::Set(id) => self.permission_sets.get(id)?.max_request_duration,
                RequestedItem::Permission(_) => self.limits.default_max_duration,
            })
            .min()
    }

    /// Approves `request` so that its grants last until `expires_at`, or forever when `None`.
    pub fn approve_request(
        &mut self,
        id: &RequestId,
        by: &UserId,
        at: Timestamp,
        expires_at: Option<Timestamp>,
    ) -> Result<(), PolicyError> {
        self.ensure_decidable(id, by, at)?;
        if let Some(expiry) = expires_at
            && expiry <= at
        {
            return Err(PolicyError::ExpiryNotAfterApproval(id.clone()));
        }
        let request = &self.requests[id];
        if let Some(max) = self.max_approval_duration(request) {
            let within = expires_at.is_some_and(|expiry| expiry.duration_since(at) <= max);
            if !within {
                return Err(PolicyError::ApprovalTooLong {
                    request: id.clone(),
                    max,
                });
            }
        }
        let request = self.requests.get_mut(id).expect("checked above");
        request.approve(by.clone(), at, expires_at)?;
        Ok(())
    }

    pub fn deny_request(
        &mut self,
        id: &RequestId,
        by: &UserId,
        at: Timestamp,
        reason: Option<String>,
    ) -> Result<(), PolicyError> {
        self.ensure_decidable(id, by, at)?;
        let request = self.requests.get_mut(id).expect("checked above");
        request.deny(by.clone(), at, reason)?;
        Ok(())
    }

    /// Withdraws an approved request; its grants stop applying at once.
    pub fn revoke_request(
        &mut self,
        id: &RequestId,
        by: &UserId,
        at: Timestamp,
    ) -> Result<(), PolicyError> {
        let request = self
            .requests
            .get(id)
            .ok_or_else(|| PolicyError::UnknownRequest(id.clone()))?;
        self.check_approver(request, by)?;
        let request = self.requests.get_mut(id).expect("checked above");
        request.revoke(by.clone(), at)?;
        Ok(())
    }

    /// Expires every pending request older than the pending timeout. Returns their ids.
    pub fn expire_overdue_requests(&mut self, now: Timestamp) -> Vec<RequestId> {
        let timeout = self.limits.pending_timeout;
        let mut expired = Vec::new();
        for request in self.requests.values_mut() {
            if request.is_overdue_at(now, timeout) {
                request.expire().expect("overdue requests are pending");
                expired.push(request.id.clone());
            }
        }
        expired
    }

    /// Checks that `by` may decide request `id` at `at`. An overdue request is expired first.
    fn ensure_decidable(
        &mut self,
        id: &RequestId,
        by: &UserId,
        at: Timestamp,
    ) -> Result<(), PolicyError> {
        let timeout = self.limits.pending_timeout;
        let request = self
            .requests
            .get(id)
            .ok_or_else(|| PolicyError::UnknownRequest(id.clone()))?;
        if request.is_overdue_at(at, timeout) {
            self.requests.get_mut(id).expect("found above").expire()?;
            return Err(RequestError::NotPending(id.clone()).into());
        }
        if !request.is_pending() {
            return Err(RequestError::NotPending(id.clone()).into());
        }
        self.check_approver(request, by)
    }

    fn check_approver(&self, request: &PermissionRequest, by: &UserId) -> Result<(), PolicyError> {
        let environment = self
            .environments
            .get(&request.environment)
            .ok_or_else(|| PolicyError::UnknownEnvironment(request.environment.clone()))?;
        let approver = self
            .approver(environment)
            .ok_or_else(|| PolicyError::NoApprover(environment.id.clone()))?;
        if approver != by {
            return Err(PolicyError::NotAnApprover {
                request: request.id.clone(),
                user: by.clone(),
            });
        }
        Ok(())
    }

    /// Grants from an approved request.
    fn grants_of<'a>(&'a self, request: &'a PermissionRequest) -> impl Iterator<Item = Grant> + 'a {
        let decision = match &request.state {
            RequestState::Approved { by, at, expires_at } => Some((by.clone(), *at, *expires_at)),
            _ => None,
        };
        decision
            .into_iter()
            .flat_map(move |(approver, approved_at, expires_at)| {
                let provenance =
                    move |permission_set: Option<PermissionSetId>| Provenance::Approved {
                        request: request.id.clone(),
                        approver: approver.clone(),
                        approved_at,
                        expires_at,
                        permission_set,
                    };
                request.items.iter().flat_map(move |item| {
                    let provenance = provenance.clone();
                    match item {
                        RequestedItem::Set(id) => {
                            let permissions = self
                                .permission_sets
                                .get(id)
                                .map(|set| set.permissions.as_slice())
                                .unwrap_or_default();
                            let id = id.clone();
                            permissions
                                .iter()
                                .map(move |permission| Grant {
                                    permission: permission.clone(),
                                    provenance: provenance(Some(id.clone())),
                                })
                                .collect::<Vec<_>>()
                        }
                        RequestedItem::Permission(permission) => vec![Grant {
                            permission: permission.clone(),
                            provenance: provenance(None),
                        }],
                    }
                })
            })
    }

    /// Every grant that applies to `environment` at `now`: the permission sets of its owner,
    /// then those of its additional groups, then the grants of its approved requests that have
    /// not expired.
    pub fn effective_grants<'a>(
        &'a self,
        environment: &'a IsolatedEnvironment,
        now: Timestamp,
    ) -> impl Iterator<Item = Grant> + 'a {
        let from_sets = environment.principals().flat_map(move |principal| {
            self.attachments
                .get(&principal)
                .into_iter()
                .flat_map(|attachment| &attachment.granted)
                .filter_map(|id| self.permission_sets.get(id))
                .flat_map(move |set| set.bind(principal.clone()))
        });
        let approved = self
            .requests_of(&environment.id)
            .flat_map(move |request| self.grants_of(request));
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
    use crate::{DomainMatcher, GroupId, Permission};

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

    fn granted(sets: &[&str]) -> Attachment {
        Attachment {
            granted: sets.iter().map(|s| set_id(s)).collect(),
            requestable: Vec::new(),
        }
    }

    fn alice() -> UserId {
        UserId::new("alice").unwrap()
    }

    fn request_id(value: &str) -> RequestId {
        RequestId::new(value).unwrap()
    }

    fn exact(domain: &str) -> Permission {
        Permission::Domain(DomainMatcher::Exact(name(domain)))
    }

    fn request(id: &str, env: &str, items: Vec<RequestedItem>) -> PermissionRequest {
        PermissionRequest::new(request_id(id), env_id(env), items, "because", None, now()).unwrap()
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

    /// alice and bob declared, with nothing attached.
    fn declared() -> BTreeMap<Principal, Attachment> {
        BTreeMap::from([
            (user("alice"), Attachment::default()),
            (user("bob"), Attachment::default()),
        ])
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
                (user("alice"), granted(&["nodejs"])),
                (group("infra"), granted(&["cloud"])),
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
        policy
            .submit_request(request(
                "r1",
                "dev-plus",
                vec![RequestedItem::Permission(exact("example.com"))],
            ))
            .unwrap();
        policy
            .approve_request(&request_id("r1"), &alice(), now(), None)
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
    fn approved_requests_grant_until_they_expire_and_only_to_their_environment() {
        let mut policy = policy();
        policy
            .submit_request(request(
                "r1",
                "dev",
                vec![RequestedItem::Permission(exact("example.com"))],
            ))
            .unwrap();
        let expiry = at("2026-11-05T13:00:00Z");
        policy
            .approve_request(&request_id("r1"), &alice(), now(), Some(expiry))
            .unwrap();

        match policy.check_domain(&env_id("dev"), &name("example.com"), now()) {
            Decision::Allow(grant) => assert_eq!(
                grant.provenance,
                Provenance::Approved {
                    request: request_id("r1"),
                    approver: alice(),
                    approved_at: now(),
                    expires_at: Some(expiry),
                    permission_set: None,
                }
            ),
            other => panic!("expected allow, got {other:?}"),
        }
        assert_eq!(
            policy.check_domain(&env_id("dev"), &name("example.com"), expiry),
            Decision::Deny(DenyReason::NoMatchingGrant)
        );
        assert!(
            !policy
                .check_domain(&env_id("dev-plus"), &name("example.com"), now())
                .is_allowed()
        );
    }

    #[test]
    fn approved_sets_expand_to_grants_naming_the_set() {
        let mut policy = Policy::new(
            vec![suffix_set(
                "prod",
                &["prod.example.com", "prod.example.net"],
            )],
            BTreeMap::from([(
                user("alice"),
                Attachment {
                    granted: Vec::new(),
                    requestable: vec![set_id("prod")],
                },
            )]),
            vec![environment("dev", user("alice"), &[])],
        )
        .unwrap();
        policy
            .submit_request(request(
                "r1",
                "dev",
                vec![RequestedItem::Set(set_id("prod"))],
            ))
            .unwrap();
        policy
            .approve_request(&request_id("r1"), &alice(), now(), None)
            .unwrap();

        let env = policy.environment(&env_id("dev")).unwrap();
        let grants: Vec<_> = policy.effective_grants(env, now()).collect();
        assert_eq!(grants.len(), 2);
        for grant in &grants {
            assert!(matches!(
                &grant.provenance,
                Provenance::Approved { permission_set: Some(set), request, .. }
                    if *set == set_id("prod") && *request == request_id("r1")
            ));
        }
        assert!(
            policy
                .check_domain(&env_id("dev"), &name("api.prod.example.net"), now())
                .is_allowed()
        );
    }

    #[test]
    fn submitting_validates_environment_requestability_and_uniqueness() {
        let mut policy = policy();
        let ad_hoc = || vec![RequestedItem::Permission(exact("example.com"))];

        assert_eq!(
            policy.submit_request(request("r1", "ghost", ad_hoc())),
            Err(PolicyError::UnknownEnvironment(env_id("ghost")))
        );
        // `nodejs` is granted to alice, not requestable; `cloud` is neither.
        for set in ["nodejs", "cloud"] {
            let error = policy
                .submit_request(request("r1", "dev", vec![RequestedItem::Set(set_id(set))]))
                .unwrap_err();
            assert!(
                matches!(error, PolicyError::NotRequestable { ref permission_set, .. } if *permission_set == set_id(set)),
                "{error}"
            );
        }
        policy
            .submit_request(request("r1", "dev", ad_hoc()))
            .unwrap();
        assert_eq!(
            policy.submit_request(request("r1", "dev", ad_hoc())),
            Err(PolicyError::DuplicateRequest(request_id("r1")))
        );
        let mut decided = request("r2", "dev", ad_hoc());
        decided.expire().unwrap();
        assert!(matches!(
            policy.submit_request(decided),
            Err(PolicyError::Request(RequestError::NotPending(_)))
        ));
        assert_eq!(policy.requests_of(&env_id("dev")).count(), 1);
    }

    #[test]
    fn only_the_owner_decides_and_group_owners_cannot_yet() {
        let mut policy = policy();
        let ad_hoc = || vec![RequestedItem::Permission(exact("example.com"))];
        policy
            .submit_request(request("r1", "dev", ad_hoc()))
            .unwrap();
        policy
            .submit_request(request("r2", "shared", ad_hoc()))
            .unwrap();
        let bob = UserId::new("bob").unwrap();

        assert_eq!(
            policy.approve_request(&request_id("r1"), &bob, now(), None),
            Err(PolicyError::NotAnApprover {
                request: request_id("r1"),
                user: bob.clone(),
            })
        );
        assert_eq!(
            policy.deny_request(&request_id("r1"), &bob, now(), None),
            Err(PolicyError::NotAnApprover {
                request: request_id("r1"),
                user: bob,
            })
        );
        assert_eq!(
            policy.approve_request(&request_id("r2"), &alice(), now(), None),
            Err(PolicyError::NoApprover(env_id("shared")))
        );
        assert_eq!(
            policy.approve_request(&request_id("nope"), &alice(), now(), None),
            Err(PolicyError::UnknownRequest(request_id("nope")))
        );
        assert!(policy.request(&request_id("r1")).unwrap().is_pending());
    }

    #[test]
    fn approval_expiry_is_checked_against_the_shortest_limit() {
        let mut policy = Policy::new(
            vec![
                suffix_set("prod", &["prod.example.com"]),
                suffix_set("lab", &["lab.example.com"]),
            ],
            BTreeMap::from([(
                user("alice"),
                Attachment {
                    granted: Vec::new(),
                    requestable: vec![set_id("prod"), set_id("lab")],
                },
            )]),
            vec![environment("dev", user("alice"), &[])],
        )
        .unwrap();
        // prod: 1h; lab: unlimited; ad hoc: 30m by default limits.
        let mut prod = policy.permission_sets[&set_id("prod")].clone();
        prod.max_request_duration = Some(SignedDuration::from_hours(1));
        policy.permission_sets.insert(set_id("prod"), prod);
        policy.set_request_limits(RequestLimits {
            pending_timeout: SignedDuration::from_hours(1),
            default_max_duration: Some(SignedDuration::from_mins(30)),
        });

        let lab_only = request("lab", "dev", vec![RequestedItem::Set(set_id("lab"))]);
        let prod_and_lab = request(
            "both",
            "dev",
            vec![
                RequestedItem::Set(set_id("prod")),
                RequestedItem::Set(set_id("lab")),
            ],
        );
        let with_ad_hoc = request(
            "mixed",
            "dev",
            vec![
                RequestedItem::Set(set_id("prod")),
                RequestedItem::Permission(exact("example.com")),
            ],
        );
        assert_eq!(policy.max_approval_duration(&lab_only), None);
        assert_eq!(
            policy.max_approval_duration(&prod_and_lab),
            Some(SignedDuration::from_hours(1))
        );
        assert_eq!(
            policy.max_approval_duration(&with_ad_hoc),
            Some(SignedDuration::from_mins(30))
        );

        for r in [lab_only, prod_and_lab, with_ad_hoc] {
            policy.submit_request(r).unwrap();
        }
        // Unlimited: permanent approval is fine.
        policy
            .approve_request(&request_id("lab"), &alice(), now(), None)
            .unwrap();
        // 1h limit: permanent and 61 minutes are too long, exactly 1h is fine.
        let error = policy
            .approve_request(&request_id("both"), &alice(), now(), None)
            .unwrap_err();
        assert!(
            matches!(error, PolicyError::ApprovalTooLong { max, .. } if max == SignedDuration::from_hours(1))
        );
        assert_eq!(
            error.to_string(),
            "request both: the approval must expire, and no later than 1h after approval"
        );
        assert!(matches!(
            policy.approve_request(
                &request_id("both"),
                &alice(),
                now(),
                Some(at("2026-11-05T13:01:00Z"))
            ),
            Err(PolicyError::ApprovalTooLong { .. })
        ));
        policy
            .approve_request(
                &request_id("both"),
                &alice(),
                now(),
                Some(at("2026-11-05T13:00:00Z")),
            )
            .unwrap();
        // Expiry must be after the approval.
        assert_eq!(
            policy.approve_request(&request_id("mixed"), &alice(), now(), Some(now())),
            Err(PolicyError::ExpiryNotAfterApproval(request_id("mixed")))
        );
        policy
            .approve_request(
                &request_id("mixed"),
                &alice(),
                now(),
                Some(at("2026-11-05T12:30:00Z")),
            )
            .unwrap();
    }

    #[test]
    fn denied_and_revoked_requests_grant_nothing() {
        let mut policy = policy();
        let ad_hoc = || vec![RequestedItem::Permission(exact("example.com"))];
        policy
            .submit_request(request("r1", "dev", ad_hoc()))
            .unwrap();
        policy
            .submit_request(request("r2", "dev", ad_hoc()))
            .unwrap();

        policy
            .deny_request(&request_id("r1"), &alice(), now(), Some("no".into()))
            .unwrap();
        assert!(matches!(
            policy.request(&request_id("r1")).unwrap().state,
            RequestState::Denied { ref reason, .. } if reason.as_deref() == Some("no")
        ));
        assert!(
            !policy
                .check_domain(&env_id("dev"), &name("example.com"), now())
                .is_allowed()
        );

        policy
            .approve_request(&request_id("r2"), &alice(), now(), None)
            .unwrap();
        assert!(
            policy
                .check_domain(&env_id("dev"), &name("example.com"), now())
                .is_allowed()
        );
        let bob = UserId::new("bob").unwrap();
        assert!(matches!(
            policy.revoke_request(&request_id("r2"), &bob, now()),
            Err(PolicyError::NotAnApprover { .. })
        ));
        policy
            .revoke_request(&request_id("r2"), &alice(), at("2026-11-05T12:30:00Z"))
            .unwrap();
        assert!(
            !policy
                .check_domain(
                    &env_id("dev"),
                    &name("example.com"),
                    at("2026-11-05T12:31:00Z")
                )
                .is_allowed()
        );
    }

    #[test]
    fn overdue_requests_expire_on_sweep_or_on_decision() {
        let mut policy = policy();
        let ad_hoc = || vec![RequestedItem::Permission(exact("example.com"))];
        policy
            .submit_request(request("r1", "dev", ad_hoc()))
            .unwrap();
        policy
            .submit_request(request("r2", "dev", ad_hoc()))
            .unwrap();
        let later = at("2026-11-05T13:00:00Z"); // default timeout is 1h

        assert_eq!(
            policy.expire_overdue_requests(at("2026-11-05T12:59:59Z")),
            vec![]
        );
        assert_eq!(
            policy.expire_overdue_requests(later),
            vec![request_id("r1"), request_id("r2")]
        );
        assert_eq!(
            policy.request(&request_id("r1")).unwrap().state,
            RequestState::Expired
        );

        policy
            .submit_request(request("r3", "dev", ad_hoc()))
            .unwrap();
        assert!(matches!(
            policy.approve_request(&request_id("r3"), &alice(), later, None),
            Err(PolicyError::Request(RequestError::NotPending(_)))
        ));
        assert_eq!(
            policy.request(&request_id("r3")).unwrap().state,
            RequestState::Expired
        );
    }

    #[test]
    fn attachments_to_unknown_sets_are_rejected() {
        let error = Policy::new(
            vec![suffix_set("nodejs", &["npmjs.org"])],
            BTreeMap::from([(user("alice"), granted(&["nodejs", "rust"]))]),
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
            declared(),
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
                declared(),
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
            declared(),
            vec![
                addressed("first", &["10.0.0.0/24", "10.0.0.7/32", "fd00::/64"]),
                addressed("second", &["10.0.1.0/24", "fd01::/64"]),
                addressed("third", &["10.0.0.0/32"]),
            ],
        )
        .unwrap_err();
        Policy::new(
            Vec::new(),
            declared(),
            vec![
                addressed("first", &["10.0.0.0/24", "10.0.0.7/32", "fd00::/64"]),
                addressed("second", &["10.0.1.0/24", "fd01::/64"]),
            ],
        )
        .unwrap();
    }

    #[test]
    fn requestable_sets_are_validated_but_not_granted() {
        let error = Policy::new(
            vec![suffix_set("nodejs", &["npmjs.org"])],
            BTreeMap::from([(
                user("alice"),
                Attachment {
                    granted: Vec::new(),
                    requestable: vec![set_id("rust")],
                },
            )]),
            Vec::new(),
        )
        .unwrap_err();
        assert!(
            matches!(error, PolicyError::UnknownPermissionSet { .. }),
            "{error}"
        );

        let policy = Policy::new(
            vec![
                suffix_set("nodejs", &["npmjs.org"]),
                suffix_set("prod", &["prod.example.com"]),
            ],
            BTreeMap::from([
                (
                    user("alice"),
                    Attachment {
                        granted: vec![set_id("nodejs")],
                        requestable: vec![set_id("prod")],
                    },
                ),
                (
                    group("infra"),
                    Attachment {
                        granted: Vec::new(),
                        requestable: vec![set_id("nodejs")],
                    },
                ),
            ]),
            vec![environment("dev", user("alice"), &["infra"])],
        )
        .unwrap();

        assert!(
            !policy
                .check_domain(&env_id("dev"), &name("prod.example.com"), now())
                .is_allowed()
        );
        let env = policy.environment(&env_id("dev")).unwrap();
        let requestable: Vec<_> = policy
            .requestable_sets(env)
            .map(|set| set.id.to_string())
            .collect();
        assert_eq!(requestable, vec!["prod", "nodejs"]);
    }

    #[test]
    fn restored_requests_skip_validation_and_grant_what_still_exists() {
        let mut policy = policy();
        // Approved earlier for a set alice may no longer request, and for a set that is gone.
        let mut kept = request(
            "kept",
            "dev",
            vec![
                RequestedItem::Set(set_id("cloud")),
                RequestedItem::Set(set_id("gone")),
            ],
        );
        kept.approve(alice(), now(), None).unwrap();
        policy.restore_request(kept.clone()).unwrap();
        // For an environment that no longer exists.
        let mut orphan = request(
            "orphan",
            "retired",
            vec![RequestedItem::Set(set_id("cloud"))],
        );
        orphan.approve(alice(), now(), None).unwrap();
        policy.restore_request(orphan).unwrap();

        assert!(matches!(
            policy.check_domain(&env_id("dev"), &name("s3.amazonaws.com"), now()),
            Decision::Allow(Grant {
                provenance: Provenance::Approved { ref request, .. },
                ..
            }) if *request == request_id("kept")
        ));
        assert_eq!(policy.requests().count(), 2);
        assert_eq!(policy.requests_of(&env_id("dev")).count(), 1);
        assert_eq!(
            policy.restore_request(kept).unwrap_err(),
            PolicyError::DuplicateRequest(request_id("kept"))
        );
    }

    #[test]
    fn environments_must_belong_to_declared_principals() {
        let error = Policy::new(
            Vec::new(),
            BTreeMap::new(),
            vec![environment("dev", user("alice"), &[])],
        )
        .unwrap_err();
        assert_eq!(
            error,
            PolicyError::UnknownPrincipal {
                environment: env_id("dev"),
                principal: user("alice"),
            }
        );

        let error = Policy::new(
            Vec::new(),
            BTreeMap::from([(user("alice"), Attachment::default())]),
            vec![environment("dev", user("alice"), &["ghosts"])],
        )
        .unwrap_err();
        assert_eq!(
            error,
            PolicyError::UnknownPrincipal {
                environment: env_id("dev"),
                principal: group("ghosts"),
            }
        );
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
            declared(),
            vec![
                environment("dev", user("alice"), &[]),
                environment("dev", user("bob"), &[]),
            ],
        )
        .unwrap_err();
        assert_eq!(error, PolicyError::DuplicateEnvironment(env_id("dev")));
    }
}
