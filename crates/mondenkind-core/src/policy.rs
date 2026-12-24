//! The policy: every environment, permission set and grant, and the questions asked of them.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use ipnet::IpNet;
use jiff::{SignedDuration, Timestamp};

use crate::{
    BastionAddress, Claims, CloudSqlInstance, DomainMatcher, DomainName, EgressName,
    EnvironmentAccess, EnvironmentId, GcpRole, Grant, GroupId, Injection, IsolatedEnvironment,
    JwtAudience, McpServerId, Permission, PermissionRequest, PermissionSet, PermissionSetId,
    Principal, Provenance, RequestError, RequestId, RequestState, RequestedItem, Scope, SecretName,
    SecretRef, TEMPORARY_SECRET_PREFIX, Tools, UserId, WarpgateRole, merge_claims,
};

/// The permission sets a principal uses.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Attachment {
    /// Granted to the principal's environments without asking.
    pub granted: Vec<PermissionSetId>,
    /// Obtainable by the principal's environments through an approved request.
    pub requestable: Vec<PermissionSetId>,
    /// What an environment the principal owns may be given on its own: chosen for it in its
    /// definition, and bound to the principal there alone.
    pub selectable: Vec<PermissionSetId>,
}

/// Limits applied to permission requests. They come from the configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestLimits {
    /// A pending request that nobody decides within this time expires.
    pub pending_timeout: SignedDuration,
    /// Longest approval of a single permission proposed by the requester, which has no
    /// permission set to carry its own limit. `None` allows approvals without expiry.
    pub default_max_duration: Option<SignedDuration>,
    /// Longest a temporary secret may be declared for, and so lasts: a request that declares
    /// one asks for no longer, and is approved for no longer.
    pub temporary_secret_max_duration: SignedDuration,
}

/// How long a temporary secret may last unless the configuration says.
pub const DEFAULT_TEMPORARY_SECRET_MAX_DURATION: SignedDuration = SignedDuration::from_hours(24);

impl Default for RequestLimits {
    fn default() -> Self {
        Self {
            pending_timeout: SignedDuration::from_hours(1),
            default_max_duration: None,
            temporary_secret_max_duration: DEFAULT_TEMPORARY_SECRET_MAX_DURATION,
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
    #[error("group {0} has members but is not declared")]
    UnknownGroup(GroupId),
    #[error("group {group}: member {user} is not a declared user")]
    UnknownMember { group: GroupId, user: UserId },
    #[error("{0} has additional groups but is not declared")]
    UndeclaredPrincipal(Principal),
    #[error("{principal}: additional group {group} is not a declared group")]
    UnknownAdditionalGroup {
        principal: Principal,
        group: GroupId,
    },
    /// A group draws on itself, straight or through others. The groups on the way, from the
    /// group back to it.
    #[error(
        "group {}: its additional groups lead back to itself ({})",
        .0.first().map(ToString::to_string).unwrap_or_default(),
        .0.iter().map(ToString::to_string).collect::<Vec<_>>().join(" -> ")
    )]
    AdditionalGroupCycle(Vec<GroupId>),
    /// A request asks for a secret that none of the environment's principals declares.
    #[error("request {request}: environment {environment} has no access to secret {secret}")]
    SecretNotAvailable {
        request: RequestId,
        environment: EnvironmentId,
        secret: SecretRef,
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
    #[error(
        "environment {environment}: permission set {permission_set} is not among {owner}'s selectable_permission_sets"
    )]
    NotSelectable {
        environment: EnvironmentId,
        owner: Principal,
        permission_set: PermissionSetId,
    },
    #[error(
        "environment {0}: nobody can approve its requests; its owner is a group without members"
    )]
    NoApprover(EnvironmentId),
    #[error("request {request}: {user} is not one of its approvers")]
    NotAnApprover { request: RequestId, user: UserId },
    /// The request was made under the environment's name when the environment was someone
    /// else's.
    #[error(
        "request {request} was made when environment {environment} was {owner}'s; nobody decides it for the environment that has the name now"
    )]
    RequestOfAnotherOwner {
        request: RequestId,
        environment: EnvironmentId,
        owner: Principal,
    },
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
    #[error("environment {environment}: serve {port} -> {to}: ports must not be 0")]
    ServePort {
        environment: EnvironmentId,
        port: u16,
        to: SocketAddr,
    },
    /// A port an environment opens to the others leads somewhere else than into it.
    #[error(
        "environment {environment}: serve {port} -> {to}: the address is outside the environment's addresses"
    )]
    ServeTarget {
        environment: EnvironmentId,
        port: u16,
        to: SocketAddr,
    },
    #[error(
        "permission set {permission_set}: {owner}, whose environments it reaches, is not a declared user or group"
    )]
    UnknownEnvironmentOwner {
        permission_set: PermissionSetId,
        owner: Principal,
    },
    #[error(
        "request {0}: access to other environments comes with a permission set and is not asked for by itself"
    )]
    EnvironmentNotRequestable(RequestId),
    #[error(
        "request {0}: a role at Warpgate comes with a permission set and is not asked for by itself"
    )]
    WarpgateRoleNotRequestable(RequestId),
    #[error("request {0}: an egress comes with a permission set and is not asked for by itself")]
    EgressNotRequestable(RequestId),
    /// A request asks for a secret whose name is a temporary secret's: such a secret is
    /// declared with the request that brings it, and is that environment's alone.
    #[error(
        "request {request}: secret {secret}: a name beginning with {TEMPORARY_SECRET_PREFIX} is a temporary secret's, which is declared (mondenkind request --temporary-secret) and not asked for"
    )]
    TemporarySecretRequested {
        request: RequestId,
        secret: SecretRef,
    },
    /// A permission set names a secret whose name is a temporary secret's.
    #[error(
        "permission set {permission_set}: secret {secret}: a name beginning with {TEMPORARY_SECRET_PREFIX} is a temporary secret's, which no set names"
    )]
    TemporarySecretInSet {
        permission_set: PermissionSetId,
        secret: SecretName,
    },
    /// A request that declares a temporary secret is not as it must be.
    #[error("request {request}: temporary secret: {problem}")]
    TemporarySecret {
        request: RequestId,
        problem: TemporarySecretProblem,
    },
    /// A request that declares a temporary secret is approved only by giving the value.
    #[error(
        "request {0} declares a temporary secret, and only giving its value approves it: mondenkind user secret fill {0}"
    )]
    ValueRequired(RequestId),
    /// A value was given for a request that declares no temporary secret.
    #[error("request {0} declares no temporary secret; it is approved as any other")]
    NoTemporarySecret(RequestId),
    /// An environment gives back only an approval in force; the request is not one.
    #[error("request {request} is {state}; only an approval in force is given back")]
    NotInForce {
        request: RequestId,
        state: OutOfForce,
    },
}

/// What a request that is not in force is, as a refusal to give it back says.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum OutOfForce {
    #[error("pending")]
    Pending,
    #[error("denied by {0}")]
    Denied(UserId),
    #[error("expired without a decision")]
    Expired,
    #[error("revoked by {0}")]
    Revoked(UserId),
    #[error("given back already")]
    Released,
    /// Approved until a time that has passed.
    #[error("approved until {0}, which has passed")]
    Lapsed(Timestamp),
    /// Approved before owners were kept, by a user who no longer approves for the
    /// environment.
    #[error("approved by {0}, who no longer approves for the environment")]
    NotStanding(UserId),
}

impl OutOfForce {
    /// What `request` is, which is not in force at `now` for an environment it is.
    fn of(request: &PermissionRequest, now: Timestamp) -> Self {
        match &request.state {
            RequestState::Pending => Self::Pending,
            RequestState::Denied { by, .. } => Self::Denied(by.clone()),
            RequestState::Expired => Self::Expired,
            RequestState::Revoked { by, .. } => Self::Revoked(by.clone()),
            RequestState::Released { .. } => Self::Released,
            RequestState::Approved { by, expires_at, .. } => match expires_at {
                Some(end) if *end <= now => Self::Lapsed(*end),
                _ => Self::NotStanding(by.clone()),
            },
        }
    }
}

/// What is wrong with a request that declares a temporary secret.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TemporarySecretProblem {
    #[error("{0}: the name of a temporary secret begins with {TEMPORARY_SECRET_PREFIX}")]
    Name(SecretName),
    /// The owner has the name in use, in another request still pending or in force.
    #[error("{secret} is in use, by request {request}; choose another name")]
    Taken {
        secret: SecretRef,
        request: RequestId,
    },
    #[error(
        "it is neither put into requests nor readable; declare where it goes (--inject), that the environment reads it (--readable), or both"
    )]
    NoUse,
    #[error("a temporary secret is declared for a time (--for)")]
    NoDuration,
    #[error("it is declared for longer than a temporary secret may last, {max:#}")]
    TooLong { max: SignedDuration },
    #[error("inject {0}: a temporary secret goes to a host named in full, not to `*.` or `regex:`")]
    NotExactHost(DomainMatcher),
    /// The environment has a value put into that header of that host already, or the
    /// request declares that twice.
    #[error("inject {host} {header}: the environment has a value put into it already")]
    HeaderTaken { host: DomainName, header: String },
    #[error("a request declares one temporary secret at most")]
    Several,
    /// Beside a temporary secret, a request asks for domains and HTTP access only: giving
    /// the value approves the whole request.
    #[error(
        "beside a temporary secret a request asks for domains (--domain, --read) only, not for {0}"
    )]
    OtherItem(String),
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
// A decision lives only as long as the check that produced it; boxing the grant would cost an
// allocation per DNS query for nothing.
#[allow(clippy::large_enum_variant)]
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

/// Why one environment does not get to another.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum EnvironmentDenied {
    /// The environment that asks is not declared in the policy.
    #[error("the environment that asks is not known")]
    UnknownEnvironment,
    /// No active grant of the environment that asks covers the other one. Said of an
    /// environment that is not there as well, unless a grant names it: what exists is not
    /// told to an environment that has no business with it.
    #[error("no grant reaches the environment")]
    NoMatchingGrant,
    /// A grant covers the other environment, but none covers the port.
    #[error("no grant for the environment has the port")]
    PortNotGranted,
    /// A grant names the other environment, and there is none of that name with the owner
    /// the grant says: it is stopped, or the name has passed to someone else.
    #[error("the environment a grant names is not there now")]
    NotThere,
    /// A grant covers the other environment and the port, which that environment does not
    /// open.
    #[error("the environment does not open the port")]
    NotServed,
}

/// Whether one environment may connect to a port of another.
#[derive(Clone, Debug, PartialEq, Eq)]
// Lives only as long as the check that produced it, as a [`Decision`] does.
#[allow(clippy::large_enum_variant)]
pub enum EnvironmentDecision {
    /// Allowed because of `grant`; the connection is led to `to`, inside the other
    /// environment.
    Allow {
        grant: Grant,
        to: SocketAddr,
    },
    Deny(EnvironmentDenied),
}

impl EnvironmentDecision {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allow { .. })
    }
}

/// Another environment that the grants of an environment reach, as things stand.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReachedEnvironment<'a> {
    pub environment: &'a IsolatedEnvironment,
    /// The ports it can be connected to on: the ones it opens, of those a grant that covers
    /// it has. Empty when it opens none of them.
    pub ports: Vec<u16>,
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
    /// The secrets each principal declares, by name. What they are is not the policy's business.
    secrets: BTreeMap<Principal, BTreeSet<SecretName>>,
    /// The users in each group: any of them approves requests from the group's environments.
    members: BTreeMap<GroupId, BTreeSet<UserId>>,
    /// The groups each principal draws on, all the way: the additional groups it names,
    /// theirs, and so on. An environment uses them as it uses the additional groups it names
    /// itself. Only resources come this way: the people of a group stay its `members`.
    additional_groups: BTreeMap<Principal, BTreeSet<GroupId>>,
    requests: BTreeMap<RequestId, PermissionRequest>,
    limits: RequestLimits,
    /// Where the Warpgate bastion is, once the policy has been told
    /// ([`Policy::set_bastion`]). Like the limits it is no definition's to say, and comes
    /// from the configuration of whatever uses the policy.
    bastion: Option<BastionAddress>,
}

/// Why a secret could not be picked by its bare name.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SecretLookupError {
    #[error("no grant for a secret named {0}")]
    NotGranted(SecretName),
    /// Several principals of the environment grant a secret of that name and none is the
    /// owner's; the caller must choose one of these.
    #[error("secret {name} is ambiguous; choose one of {}", candidates.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "))]
    Ambiguous {
        name: SecretName,
        candidates: Vec<SecretRef>,
    },
}

impl Policy {
    /// Builds a policy with no secrets declared; see [`with_secrets`](Self::with_secrets).
    pub fn new(
        permission_sets: Vec<PermissionSet>,
        attachments: BTreeMap<Principal, Attachment>,
        environments: Vec<IsolatedEnvironment>,
    ) -> Result<Self, PolicyError> {
        Self::with_secrets(permission_sets, attachments, environments, BTreeMap::new())
    }

    /// Builds a policy with no group members and no principal drawing on a group; see
    /// [`build`](Self::build).
    pub fn with_secrets(
        permission_sets: Vec<PermissionSet>,
        attachments: BTreeMap<Principal, Attachment>,
        environments: Vec<IsolatedEnvironment>,
        secrets: BTreeMap<Principal, BTreeSet<SecretName>>,
    ) -> Result<Self, PolicyError> {
        Self::build(
            permission_sets,
            attachments,
            environments,
            secrets,
            BTreeMap::new(),
            BTreeMap::new(),
        )
    }

    /// Builds a policy, rejecting duplicate identifiers, attachments to unknown permission
    /// sets, environments of undeclared principals, permission sets that ask a principal for
    /// a secret it does not declare, members that are not declared users of declared
    /// groups, additional groups that are not declared or lead back to their group,
    /// permission sets that reach the environments of an undeclared principal, and
    /// environments that open a port leading outside their own addresses.
    ///
    /// `additional_groups` are the groups each principal names as ones it draws on: every
    /// environment the principal is one of then uses them too, and the ones they name in
    /// turn, as it uses the additional groups it names itself.
    pub fn build(
        permission_sets: Vec<PermissionSet>,
        attachments: BTreeMap<Principal, Attachment>,
        environments: Vec<IsolatedEnvironment>,
        secrets: BTreeMap<Principal, BTreeSet<SecretName>>,
        members: BTreeMap<GroupId, BTreeSet<UserId>>,
        additional_groups: BTreeMap<Principal, BTreeSet<GroupId>>,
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
                .chain(&attachment.selectable)
                .find(|id| !policy.permission_sets.contains_key(*id))
            {
                return Err(PolicyError::UnknownPermissionSet {
                    principal: principal.clone(),
                    permission_set: unknown.clone(),
                });
            }
        }
        // A temporary secret is the environment's that declared it, and no set's to lend.
        for set in policy.permission_sets.values() {
            if let Some(parameter) = set
                .secrets
                .iter()
                .find(|parameter| parameter.name.is_temporary())
            {
                return Err(PolicyError::TemporarySecretInSet {
                    permission_set: set.id.clone(),
                    secret: parameter.name.clone(),
                });
            }
        }
        // A set may ask a principal for a secret the principal has not declared: owners store
        // their own secrets, often after the set is theirs to use. A secret missing when it is
        // used is said so then.
        for (group, users) in &members {
            if !attachments.contains_key(&Principal::Group(group.clone())) {
                return Err(PolicyError::UnknownGroup(group.clone()));
            }
            if let Some(user) = users
                .iter()
                .find(|user| !attachments.contains_key(&Principal::User((*user).clone())))
            {
                return Err(PolicyError::UnknownMember {
                    group: group.clone(),
                    user: user.clone(),
                });
            }
        }
        for (principal, groups) in &additional_groups {
            if !attachments.contains_key(principal) {
                return Err(PolicyError::UndeclaredPrincipal(principal.clone()));
            }
            if let Some(group) = groups
                .iter()
                .find(|group| !attachments.contains_key(&Principal::Group((*group).clone())))
            {
                return Err(PolicyError::UnknownAdditionalGroup {
                    principal: principal.clone(),
                    group: group.clone(),
                });
            }
        }
        policy.additional_groups = reached(&additional_groups)?;
        policy.attachments = attachments;
        policy.secrets = secrets;
        policy.members = members;
        // A set reaches the environments of an owner there is: a name written wrongly would
        // otherwise reach nothing, and say so nowhere.
        for set in policy.permission_sets.values() {
            let unknown = set
                .permissions
                .iter()
                .filter_map(Permission::environment)
                .find(|access| !policy.attachments.contains_key(&access.owner));
            if let Some(access) = unknown {
                return Err(PolicyError::UnknownEnvironmentOwner {
                    permission_set: set.id.clone(),
                    owner: access.owner.clone(),
                });
            }
        }
        for environment in environments {
            if policy.environments.contains_key(&environment.id) {
                return Err(PolicyError::DuplicateEnvironment(environment.id));
            }
            if let Some(error) = policy.find_overlap(&environment) {
                return Err(error);
            }
            // The groups its principals draw on are declared: that was checked above.
            let unknown = environment
                .named_principals()
                .find(|principal| !policy.attachments.contains_key(principal));
            if let Some(principal) = unknown {
                return Err(PolicyError::UnknownPrincipal {
                    environment: environment.id,
                    principal,
                });
            }
            let selectable = &policy.attachments[&environment.owner].selectable;
            if let Some(set) = environment
                .permission_sets
                .iter()
                .find(|set| !selectable.contains(set))
            {
                return Err(PolicyError::NotSelectable {
                    permission_set: set.clone(),
                    owner: environment.owner.clone(),
                    environment: environment.id,
                });
            }
            // What an environment opens leads into the environment and nowhere else: the
            // proxy connects there from its own network, where much else can be reached.
            for (port, to) in &environment.serve {
                let (port, to) = (*port, *to);
                if port == 0 || to.port() == 0 {
                    return Err(PolicyError::ServePort {
                        environment: environment.id,
                        port,
                        to,
                    });
                }
                if !environment
                    .addresses
                    .iter()
                    .any(|range| range.contains(&to.ip()))
                {
                    return Err(PolicyError::ServeTarget {
                        environment: environment.id,
                        port,
                        to,
                    });
                }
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

    /// Every environment, in id order.
    pub fn environments(&self) -> impl Iterator<Item = &IsolatedEnvironment> + '_ {
        self.environments.values()
    }

    pub fn permission_set(&self, id: &PermissionSetId) -> Option<&PermissionSet> {
        self.permission_sets.get(id)
    }

    /// The groups whose resources `environment` uses besides its owner's, in name order:
    /// the additional groups it names, and the ones its owner and they draw on in turn.
    pub fn groups(&self, environment: &IsolatedEnvironment) -> BTreeSet<GroupId> {
        let mut groups = environment.additional_groups.clone();
        if self.additional_groups.is_empty() {
            return groups;
        }
        for principal in environment.named_principals() {
            if let Some(reached) = self.additional_groups.get(&principal) {
                groups.extend(reached.iter().cloned());
            }
        }
        groups
    }

    /// Every principal whose resources `environment` may use: its owner first, then the
    /// groups it draws on ([`groups`](Self::groups)), each once. They lend what they have;
    /// none of them approves, which stays with the owner.
    pub fn principals(&self, environment: &IsolatedEnvironment) -> Vec<Principal> {
        let owner = &environment.owner;
        std::iter::once(owner.clone())
            .chain(
                self.groups(environment)
                    .into_iter()
                    .map(Principal::Group)
                    .filter(|group| group != owner),
            )
            .collect()
    }

    /// Permission sets that `environment` may request, each once: what its principals make
    /// requestable, then what its owner may choose for it.
    pub fn requestable_sets<'a>(
        &'a self,
        environment: &'a IsolatedEnvironment,
    ) -> impl Iterator<Item = &'a PermissionSet> + 'a {
        let mut seen = BTreeSet::new();
        self.principals(environment)
            .into_iter()
            .flat_map(|principal| {
                self.attachments
                    .get(&principal)
                    .into_iter()
                    .flat_map(|attachment| attachment.requestable.iter())
            })
            .chain(
                self.attachments
                    .get(&environment.owner)
                    .into_iter()
                    .flat_map(|attachment| attachment.selectable.iter()),
            )
            .filter(|id| seen.insert(*id))
            .filter_map(|id| self.permission_sets.get(id))
            .collect::<Vec<_>>()
            .into_iter()
    }

    /// Whether `environment`'s owner may choose `set` for it: then it may also be requested,
    /// and approved without expiry.
    pub fn selectable_for(&self, environment: &IsolatedEnvironment, set: &PermissionSetId) -> bool {
        self.attachments
            .get(&environment.owner)
            .is_some_and(|attachment| attachment.selectable.contains(set))
    }

    /// Longest time an approval of `set` for `environment` may last: none for a set its
    /// owner may choose, else the set's own limit. `None` means no limit.
    pub fn request_limit(
        &self,
        environment: &IsolatedEnvironment,
        set: &PermissionSet,
    ) -> Option<SignedDuration> {
        if self.selectable_for(environment, &set.id) {
            None
        } else {
            set.max_request_duration
        }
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

    /// Where the Warpgate bastion is, if the policy has been told.
    pub fn bastion(&self) -> Option<&BastionAddress> {
        self.bastion.as_ref()
    }

    /// Tells the policy where the Warpgate bastion takes logins, or that there is none.
    ///
    /// From then on a role held there ([`Permission::Warpgate`]) lets its environment look
    /// the bastion's name up and connect to it on that port, over raw TCP, for as long as
    /// the role is held. Nothing else of that host is reached by it: another port, or
    /// HTTP(S), takes a permission that names the host. A policy that has not been told
    /// gives a role no way anywhere.
    pub fn set_bastion(&mut self, bastion: Option<BastionAddress>) {
        self.bastion = bastion;
    }

    /// The bastion, where `permission` is a role there: what holding it opens the way to.
    fn bastion_of(&self, permission: &Permission) -> Option<&BastionAddress> {
        permission.warpgate().and(self.bastion.as_ref())
    }

    /// Whether `permission`, held, lets `name` be resolved and reached: where the
    /// permission says so by itself ([`Permission::covers_domain`]), and, for a role at
    /// the bastion, where `name` is the bastion's.
    ///
    /// What a permission says by itself is all there is to most of them. A role says
    /// nothing of where it is held, and reaches what the policy was told of the bastion:
    /// whoever asks what a permission reaches here asks this, and not the permission.
    pub fn covers_domain(&self, permission: &Permission, name: &DomainName) -> bool {
        permission.covers_domain(name)
            || self
                .bastion_of(permission)
                .is_some_and(|bastion| bastion.is_called(name))
    }

    /// Whether `permission`, held, names `name` for raw TCP, on whatever port
    /// ([`Permission::covers_tcp_host`]): for a role at the bastion, the bastion's name.
    pub fn covers_tcp_host(&self, permission: &Permission, name: &DomainName) -> bool {
        permission.covers_tcp_host(name)
            || self
                .bastion_of(permission)
                .is_some_and(|bastion| bastion.is_called(name))
    }

    /// Whether `permission`, held, lets a raw TCP connection to `name` on `port` through
    /// ([`Permission::allows_tcp`]): for a role at the bastion, to where the bastion takes
    /// logins, and to no other port of it.
    pub fn allows_tcp(&self, permission: &Permission, name: &DomainName, port: u16) -> bool {
        permission.allows_tcp(name, port)
            || self
                .bastion_of(permission)
                .is_some_and(|bastion| bastion.is_at(name, port))
    }

    pub fn request(&self, id: &RequestId) -> Option<&PermissionRequest> {
        self.requests.get(id)
    }

    /// Every request, in id order.
    pub fn requests(&self) -> impl Iterator<Item = &PermissionRequest> + '_ {
        self.requests.values()
    }

    /// The requests that are `environment`'s, in id order
    /// ([`is_request_of`](Self::is_request_of)).
    pub fn requests_of<'a>(
        &'a self,
        environment: &'a IsolatedEnvironment,
    ) -> impl Iterator<Item = &'a PermissionRequest> + 'a {
        self.requests
            .values()
            .filter(move |request| self.is_request_of(environment, request))
    }

    /// Whether `request` is `environment`'s: made under its name, while the environment was
    /// its present owner's. A request is the owner's environment's and no other's: when the
    /// name comes to be another owner's environment, what was asked and approved before is
    /// kept, and is neither shown to the new one, nor decided for it, nor in force there. A
    /// request recorded before owners were kept goes by the name alone.
    pub fn is_request_of(
        &self,
        environment: &IsolatedEnvironment,
        request: &PermissionRequest,
    ) -> bool {
        request.environment == environment.id
            && request
                .owner
                .as_ref()
                .is_none_or(|owner| *owner == environment.owner)
    }

    /// Whether an approval of `request`, one of `environment`'s, holds as far as whose the
    /// environment is goes. A request recorded before owners were kept says nothing of whose
    /// the environment was when it was approved, and so holds only while the user who
    /// approved it still approves for the environment.
    fn approval_stands(
        &self,
        environment: &IsolatedEnvironment,
        request: &PermissionRequest,
    ) -> bool {
        match (&request.owner, &request.state) {
            (None, RequestState::Approved { by, .. }) => self.approvers(environment).contains(&by),
            _ => true,
        }
    }

    /// The user who decides requests from `environment`: its owner.
    ///
    /// Group-owned environments have no approver until groups have members.
    /// The users in `group`, in name order; none for an unknown group.
    pub fn members(&self, group: &GroupId) -> impl Iterator<Item = &UserId> {
        self.members.get(group).into_iter().flatten()
    }

    /// Who may decide requests from `environment`: its owner, or every member of the group
    /// that owns it. The groups it draws on do not approve, whether the environment names
    /// them or a principal of its does; the owner vouches for the environment. Empty when
    /// the owning group has no members.
    pub fn approvers<'a>(&'a self, environment: &'a IsolatedEnvironment) -> Vec<&'a UserId> {
        match &environment.owner {
            Principal::User(user) => vec![user],
            Principal::Group(group) => self.members(group).collect(),
        }
    }

    /// Puts back a request recorded earlier, in whatever state it reached, without the checks
    /// of [`submit_request`](Self::submit_request): the definitions may have changed since it
    /// was submitted, and the record is kept as history either way. A request for an
    /// environment that no longer exists is inert, as is one made when the environment was
    /// another owner's; a set that no longer exists grants nothing.
    pub fn restore_request(&mut self, request: PermissionRequest) -> Result<(), PolicyError> {
        if self.requests.contains_key(&request.id) {
            return Err(PolicyError::DuplicateRequest(request.id));
        }
        self.requests.insert(request.id.clone(), request);
        Ok(())
    }

    /// Records a pending request after checking it as
    /// [`check_submission`](Self::check_submission) does. The request is recorded as that
    /// environment's under its present owner.
    pub fn submit_request(&mut self, mut request: PermissionRequest) -> Result<(), PolicyError> {
        request.owner = Some(self.requester(&request)?.owner.clone());
        self.requests.insert(request.id.clone(), request);
        Ok(())
    }

    /// Whether [`submit_request`](Self::submit_request) would record `request`, and why not
    /// otherwise; nothing is recorded. For whoever has a reason of their own to refuse a
    /// request and gives it only for one the policy would take.
    pub fn check_submission(&self, request: &PermissionRequest) -> Result<(), PolicyError> {
        self.requester(request).map(|_| ())
    }

    /// The environment `request` is from, when the request may be recorded: it is pending
    /// and new, its environment exists and has someone to approve for it, and that
    /// environment may ask for everything in it. A permission set it names is requestable
    /// by the environment, a secret is one of its principals', and no way into another
    /// environment is asked for.
    fn requester(&self, request: &PermissionRequest) -> Result<&IsolatedEnvironment, PolicyError> {
        if !request.is_pending() {
            return Err(RequestError::NotPending(request.id.clone()).into());
        }
        if self.requests.contains_key(&request.id) {
            return Err(PolicyError::DuplicateRequest(request.id.clone()));
        }
        let environment = self
            .environments
            .get(&request.environment)
            .ok_or_else(|| PolicyError::UnknownEnvironment(request.environment.clone()))?;
        if self.approvers(environment).is_empty() {
            return Err(PolicyError::NoApprover(request.environment.clone()));
        }
        for item in &request.items {
            match item {
                RequestedItem::Set(id) => {
                    if !self.requestable_sets(environment).any(|set| set.id == *id) {
                        return Err(PolicyError::NotRequestable {
                            request: request.id.clone(),
                            environment: request.environment.clone(),
                            permission_set: id.clone(),
                        });
                    }
                }
                RequestedItem::Permission(Permission::Secret { secret, .. }) => {
                    if secret.name.is_temporary() {
                        return Err(PolicyError::TemporarySecretRequested {
                            request: request.id.clone(),
                            secret: secret.clone(),
                        });
                    }
                    if !self.secret_available_to(environment, secret) {
                        return Err(PolicyError::SecretNotAvailable {
                            request: request.id.clone(),
                            environment: request.environment.clone(),
                            secret: secret.clone(),
                        });
                    }
                }
                // Whoever approves answers for the environment that asks, not for the one
                // it would get into: who reaches whose environments is written in the sets.
                RequestedItem::Permission(Permission::Environment(_)) => {
                    return Err(PolicyError::EnvironmentNotRequestable(request.id.clone()));
                }
                // Whoever approves answers for the environment, and is not thereby the one
                // to say which of the bastion's roles it may hold: a role names no target,
                // and what it reaches is decided elsewhere. Which environments may hold or
                // ask for which roles is written in the sets.
                RequestedItem::Permission(Permission::Warpgate(_)) => {
                    return Err(PolicyError::WarpgateRoleNotRequestable(request.id.clone()));
                }
                // Which egresses an environment may go out through, and which it may ask
                // for, is written in the sets: an egress is asked for with its set.
                RequestedItem::Permission(Permission::Egress(_)) => {
                    return Err(PolicyError::EgressNotRequestable(request.id.clone()));
                }
                RequestedItem::Permission(
                    Permission::Http(_)
                    | Permission::Mcp(_)
                    | Permission::Tcp(_)
                    | Permission::Gcp(_)
                    | Permission::GcpHost(_)
                    | Permission::Jwt(_)
                    | Permission::CloudSql(_),
                ) => {}
                RequestedItem::TemporarySecret { .. } => {}
            }
        }
        if request.temporary_secret().is_some() {
            self.check_declaration(environment, request)
                .map_err(|problem| PolicyError::TemporarySecret {
                    request: request.id.clone(),
                    problem,
                })?;
        }
        Ok(environment)
    }

    /// Whether `request`, which declares a temporary secret, may be taken from
    /// `environment`, as things stand when it is made. The secret has a temporary secret's
    /// name, which no other request of the owner's still pending or in force uses; it is
    /// put into requests or readable, or both, and goes only to hosts named in full, into
    /// headers that the environment has nothing put into yet; it lasts a time, within the
    /// limit; and it is the only one the request declares, which asks for domains and HTTP
    /// access beside it and for nothing else.
    fn check_declaration(
        &self,
        environment: &IsolatedEnvironment,
        request: &PermissionRequest,
    ) -> Result<(), TemporarySecretProblem> {
        let now = request.requested_at;
        let declared = request.temporary_secret().expect("checked by the caller");
        let mut declarations = 0;
        for item in &request.items {
            match item {
                RequestedItem::TemporarySecret { .. } => declarations += 1,
                RequestedItem::Permission(Permission::Http(_)) => {}
                RequestedItem::Set(id) => {
                    return Err(TemporarySecretProblem::OtherItem(format!(
                        "permission set {id}"
                    )));
                }
                RequestedItem::Permission(permission) => {
                    return Err(TemporarySecretProblem::OtherItem(
                        permission_kind(permission).to_owned(),
                    ));
                }
            }
        }
        if declarations > 1 {
            return Err(TemporarySecretProblem::Several);
        }
        if !declared.secret.is_temporary() {
            return Err(TemporarySecretProblem::Name(declared.secret.clone()));
        }
        if !declared.readable && declared.inject.is_empty() {
            return Err(TemporarySecretProblem::NoUse);
        }
        let Some(asked) = request.requested_for else {
            return Err(TemporarySecretProblem::NoDuration);
        };
        if let Some(max) = self.max_approval_duration(request)
            && asked > max
        {
            return Err(TemporarySecretProblem::TooLong { max });
        }
        // The headers the environment has values put into, and the ones of declarations it
        // waits on: two values for one header would leave which one goes to a rule.
        let held: Vec<Injection> = self
            .effective_grants(environment, now)
            .flat_map(|grant| grant.permission.injections().to_vec())
            .chain(
                self.requests_of(environment)
                    .filter(|other| {
                        other.is_pending() && !other.is_overdue_at(now, self.limits.pending_timeout)
                    })
                    .filter_map(|other| other.temporary_secret())
                    .flat_map(|other| other.inject.to_vec()),
            )
            .collect();
        let mut declared_here: Vec<(&DomainName, &str)> = Vec::new();
        for injection in declared.inject {
            let DomainMatcher::Exact(host) = &injection.domain else {
                return Err(TemporarySecretProblem::NotExactHost(
                    injection.domain.clone(),
                ));
            };
            let taken = held.iter().any(|other| {
                other.covers_host(host) && other.header().eq_ignore_ascii_case(injection.header())
            }) || declared_here.iter().any(|(other, header)| {
                *other == host && header.eq_ignore_ascii_case(injection.header())
            });
            if taken {
                return Err(TemporarySecretProblem::HeaderTaken {
                    host: host.clone(),
                    header: injection.header().to_owned(),
                });
            }
            declared_here.push((host, injection.header()));
        }
        let secret = SecretRef::new(environment.owner.clone(), declared.secret.clone());
        if let Some(other) = self.requests.values().find(|other| {
            other
                .temporary_secret()
                .is_some_and(|d| d.secret == declared.secret)
                && self
                    .owner_of(other)
                    .is_some_and(|owner| *owner == secret.owner)
                && self.holds_name(other, now)
        }) {
            return Err(TemporarySecretProblem::Taken {
                secret,
                request: other.id.clone(),
            });
        }
        Ok(())
    }

    /// Whose environment `request` was made from: the owner recorded with it, or, for one
    /// recorded before owners were kept, the owner of the environment of its name, if there
    /// is one.
    fn owner_of<'a>(&'a self, request: &'a PermissionRequest) -> Option<&'a Principal> {
        request.owner.as_ref().or_else(|| {
            self.environments
                .get(&request.environment)
                .map(|environment| &environment.owner)
        })
    }

    /// Whether `request`, which declares a temporary secret, keeps its name from others at
    /// `now`: while it waits for its value, and, approved, until it expires. That holds when
    /// its environment is gone, or is someone else's now: the environment may come back as
    /// its owner's before then, and the approval with it, and the grant it gives would then
    /// take the value of whatever else had the name. Its own value was deleted when it went.
    fn holds_name(&self, request: &PermissionRequest, now: Timestamp) -> bool {
        match &request.state {
            RequestState::Pending => !request.is_overdue_at(now, self.limits.pending_timeout),
            RequestState::Approved { expires_at, .. } => expires_at.is_none_or(|end| now < end),
            RequestState::Denied { .. }
            | RequestState::Expired
            | RequestState::Revoked { .. }
            | RequestState::Released { .. } => false,
        }
    }

    /// Whether `request` is in force at `now`: approved, and not yet expired, for an
    /// environment that is there and is the one it was made from, under an approval that
    /// still stands. What a temporary secret's value is kept for.
    pub fn in_force(&self, request: &PermissionRequest, now: Timestamp) -> bool {
        let RequestState::Approved { expires_at, .. } = &request.state else {
            return false;
        };
        expires_at.is_none_or(|end| now < end)
            && self
                .environments
                .get(&request.environment)
                .is_some_and(|environment| {
                    self.is_request_of(environment, request)
                        && self.approval_stands(environment, request)
                })
    }

    /// Whether `secret` belongs to one of `environment`'s principals and is declared.
    fn secret_available_to(&self, environment: &IsolatedEnvironment, secret: &SecretRef) -> bool {
        self.principals(environment).contains(&secret.owner)
            && self
                .secrets
                .get(&secret.owner)
                .is_some_and(|declared| declared.contains(&secret.name))
    }

    /// The secrets `principal` declares.
    pub fn declared_secrets(&self, principal: &Principal) -> impl Iterator<Item = &SecretName> {
        self.secrets.get(principal).into_iter().flatten()
    }

    /// Every active grant of a secret to `environment`, owner's first.
    pub fn secret_grants<'a>(
        &'a self,
        environment: &'a IsolatedEnvironment,
        now: Timestamp,
    ) -> impl Iterator<Item = Grant> + 'a {
        self.effective_grants(environment, now)
            .filter(|grant| grant.permission.secret().is_some())
    }

    /// The declared secret `environment` means by the bare `name` when asking for it: the
    /// owner's if the owner declares one, else the only principal's that does, else ambiguous.
    pub fn resolve_declared_secret(
        &self,
        environment: &IsolatedEnvironment,
        name: &SecretName,
    ) -> Result<SecretRef, SecretLookupError> {
        let mut candidates: Vec<SecretRef> = self
            .principals(environment)
            .into_iter()
            .filter(|principal| {
                self.secrets
                    .get(principal)
                    .is_some_and(|declared| declared.contains(name))
            })
            .map(|principal| SecretRef::new(principal, name.clone()))
            .collect();
        if let Some(owned) = candidates
            .iter()
            .find(|secret| secret.owner == environment.owner)
        {
            return Ok(owned.clone());
        }
        candidates.sort();
        match candidates.len() {
            0 => Err(SecretLookupError::NotGranted(name.clone())),
            1 => Ok(candidates.remove(0)),
            _ => Err(SecretLookupError::Ambiguous {
                name: name.clone(),
                candidates,
            }),
        }
    }

    /// The secret `environment` means by the bare `name`: the owner's if the owner grants one,
    /// else the only one, else ambiguous. A qualified reference needs no resolving.
    pub fn resolve_secret(
        &self,
        environment: &IsolatedEnvironment,
        name: &SecretName,
        now: Timestamp,
    ) -> Result<SecretRef, SecretLookupError> {
        let mut candidates: Vec<SecretRef> = Vec::new();
        for grant in self.secret_grants(environment, now) {
            let (secret, _) = grant.permission.secret().expect("filtered to secrets");
            if secret.name == *name && !candidates.contains(secret) {
                candidates.push(secret.clone());
            }
        }
        if let Some(owned) = candidates
            .iter()
            .find(|secret| secret.owner == environment.owner)
        {
            return Ok(owned.clone());
        }
        candidates.sort();
        match candidates.len() {
            0 => Err(SecretLookupError::NotGranted(name.clone())),
            1 => Ok(candidates.remove(0)),
            _ => Err(SecretLookupError::Ambiguous {
                name: name.clone(),
                candidates,
            }),
        }
    }

    /// Longest time an approval of `request` may last: the shortest limit among its items.
    /// `None` means the approval may be permanent.
    pub fn max_approval_duration(&self, request: &PermissionRequest) -> Option<SignedDuration> {
        let environment = self.environments.get(&request.environment);
        request
            .items
            .iter()
            .filter_map(|item| match item {
                RequestedItem::Set(id) => {
                    let set = self.permission_sets.get(id)?;
                    match environment {
                        Some(environment) => self.request_limit(environment, set),
                        None => set.max_request_duration,
                    }
                }
                RequestedItem::Permission(_) => self.limits.default_max_duration,
                RequestedItem::TemporarySecret { .. } => {
                    Some(self.limits.temporary_secret_max_duration)
                }
            })
            .min()
    }

    /// Approves `request` so that its grants last until `expires_at`, or forever when `None`.
    /// A request that declares a temporary secret is not approved so: only its value does
    /// that ([`approve_with_value`](Self::approve_with_value)).
    pub fn approve_request(
        &mut self,
        id: &RequestId,
        by: &UserId,
        at: Timestamp,
        expires_at: Option<Timestamp>,
    ) -> Result<(), PolicyError> {
        let request = self
            .requests
            .get(id)
            .ok_or_else(|| PolicyError::UnknownRequest(id.clone()))?;
        if request.temporary_secret().is_some() {
            return Err(PolicyError::ValueRequired(id.clone()));
        }
        self.approve(id, by, at, expires_at)
    }

    /// Approves `request`, which declares a temporary secret, as its value is given: whoever
    /// gives it keeps it where the policy does not see. Otherwise as
    /// [`approve_request`](Self::approve_request).
    pub fn approve_with_value(
        &mut self,
        id: &RequestId,
        by: &UserId,
        at: Timestamp,
        expires_at: Option<Timestamp>,
    ) -> Result<(), PolicyError> {
        let request = self
            .requests
            .get(id)
            .ok_or_else(|| PolicyError::UnknownRequest(id.clone()))?;
        let Some(declared) = request.temporary_secret() else {
            return Err(PolicyError::NoTemporarySecret(id.clone()));
        };
        // The name was the owner's once when the request was made; it is checked again, so
        // that no two requests in force bring a value under one name, whatever came between.
        if let Some(owner) = self.owner_of(request) {
            let secret = SecretRef::new(owner.clone(), declared.secret.clone());
            let filled = self.requests.values().find(|other| {
                other.id != *id
                    && other
                        .temporary_secret()
                        .is_some_and(|d| *d.secret == secret.name)
                    && self.owner_of(other) == Some(&secret.owner)
                    && matches!(other.state, RequestState::Approved { .. })
                    && self.holds_name(other, at)
            });
            if let Some(other) = filled {
                return Err(PolicyError::TemporarySecret {
                    request: id.clone(),
                    problem: TemporarySecretProblem::Taken {
                        secret,
                        request: other.id.clone(),
                    },
                });
            }
        }
        self.approve(id, by, at, expires_at)
    }

    fn approve(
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

    /// Gives back an approved request, for the environment that made it, once what it asked
    /// for is done with; its grants stop applying at once. Only a request in force at `at` is
    /// given back ([`in_force`](Self::in_force)), whatever it asks for, and only by an
    /// environment it is: the one of its name, while that is still its owner's. To any other
    /// environment the request is unknown.
    pub fn release_request(
        &mut self,
        id: &RequestId,
        environment: &EnvironmentId,
        at: Timestamp,
    ) -> Result<(), PolicyError> {
        let request = self
            .requests
            .get(id)
            .ok_or_else(|| PolicyError::UnknownRequest(id.clone()))?;
        let theirs = self
            .environments
            .get(environment)
            .is_some_and(|environment| self.is_request_of(environment, request));
        if !theirs {
            return Err(PolicyError::UnknownRequest(id.clone()));
        }
        if !self.in_force(request, at) {
            return Err(PolicyError::NotInForce {
                request: id.clone(),
                state: OutOfForce::of(request, at),
            });
        }
        let request = self.requests.get_mut(id).expect("checked above");
        request.release(at)?;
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
        // Whoever approves for the environment now answers for it as it is now, not for
        // what was asked from the name when it was someone else's.
        if let Some(owner) = &request.owner
            && *owner != environment.owner
        {
            return Err(PolicyError::RequestOfAnotherOwner {
                request: request.id.clone(),
                environment: environment.id.clone(),
                owner: owner.clone(),
            });
        }
        let approvers = self.approvers(environment);
        if approvers.is_empty() {
            return Err(PolicyError::NoApprover(environment.id.clone()));
        }
        if !approvers.contains(&by) {
            return Err(PolicyError::NotAnApprover {
                request: request.id.clone(),
                user: by.clone(),
            });
        }
        Ok(())
    }

    /// The principal that offers `set` to `environment` now: the owner, when it makes the set
    /// requestable or may choose it for the environment, then the groups it draws on that
    /// make it requestable. None when nobody does any more, and an approval of it grants
    /// nothing.
    fn offering_principal(
        &self,
        environment: &IsolatedEnvironment,
        set: &PermissionSetId,
    ) -> Option<Principal> {
        if self.selectable_for(environment, set) {
            return Some(environment.owner.clone());
        }
        self.principals(environment).into_iter().find(|principal| {
            self.attachments
                .get(principal)
                .is_some_and(|attachment| attachment.requestable.contains(set))
        })
    }

    /// The grants an approved request gives `environment`, which the request is one of. A
    /// set's permissions are granted as they are, while some principal still offers it; its
    /// secret parameters are bound to that principal. A secret asked for by itself is granted
    /// while its owner is still one of the environment's principals. Nothing is granted by an
    /// approval that no longer stands ([`approval_stands`](Self::approval_stands)).
    fn grants_of<'a>(
        &'a self,
        environment: &'a IsolatedEnvironment,
        request: &'a PermissionRequest,
    ) -> impl Iterator<Item = Grant> + 'a {
        let decision = match &request.state {
            RequestState::Approved { by, at, expires_at }
                if self.approval_stands(environment, request) =>
            {
                Some((by.clone(), *at, *expires_at))
            }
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
                            let Some(set) = self.permission_sets.get(id) else {
                                return Vec::new();
                            };
                            let Some(principal) = self.offering_principal(environment, id) else {
                                return Vec::new();
                            };
                            let secrets =
                                set.secrets.iter().map(move |parameter| Permission::Secret {
                                    secret: SecretRef::new(
                                        principal.clone(),
                                        parameter.name.clone(),
                                    ),
                                    scope: parameter.scope.clone(),
                                    inject: parameter.inject.clone(),
                                    ssh: parameter.ssh.clone(),
                                });
                            set.permissions
                                .iter()
                                .cloned()
                                .chain(secrets)
                                .map(move |permission| Grant {
                                    permission,
                                    provenance: provenance(Some(id.clone())),
                                })
                                .collect::<Vec<_>>()
                        }
                        // The owner's, under the name declared, for this environment alone:
                        // the request is the environment's only while it is that owner's.
                        RequestedItem::TemporarySecret { secret, inject, .. } => {
                            vec![Grant {
                                permission: Permission::Secret {
                                    secret: SecretRef::new(
                                        environment.owner.clone(),
                                        secret.clone(),
                                    ),
                                    scope: Scope::new(),
                                    inject: inject.clone(),
                                    ssh: Vec::new(),
                                },
                                provenance: provenance(None),
                            }]
                        }
                        RequestedItem::Permission(permission) => {
                            // A secret is its owner's to lend, and only to environments
                            // that draw on that owner. An approval does not outlast that:
                            // not when a group is taken away, and not when the
                            // environment's name passes to another owner.
                            let withdrawn = permission.secret().is_some_and(|(secret, _)| {
                                !self.principals(environment).contains(&secret.owner)
                            });
                            if withdrawn {
                                return Vec::new();
                            }
                            vec![Grant {
                                permission: permission.clone(),
                                provenance: provenance(None),
                            }]
                        }
                    }
                })
            })
    }

    /// Every grant that applies to `environment` at `now`: the permission sets of its owner,
    /// then those of the groups it draws on, then the ones chosen for it, bound to its owner,
    /// then the grants of its approved requests that have not expired.
    pub fn effective_grants<'a>(
        &'a self,
        environment: &'a IsolatedEnvironment,
        now: Timestamp,
    ) -> impl Iterator<Item = Grant> + 'a {
        let principals = self.principals(environment).into_iter();
        let from_sets = principals.flat_map(move |principal| {
            self.attachments
                .get(&principal)
                .into_iter()
                .flat_map(|attachment| &attachment.granted)
                .filter_map(|id| self.permission_sets.get(id))
                .flat_map(move |set| set.bind(principal.clone()))
        });
        let chosen = environment
            .permission_sets
            .iter()
            .filter_map(|id| self.permission_sets.get(id))
            .flat_map(move |set| set.bind(environment.owner.clone()));
        let from_sets = from_sets.chain(chosen);
        let approved = self
            .requests_of(environment)
            .flat_map(move |request| self.grants_of(environment, request));
        from_sets
            .chain(approved)
            .filter(move |grant| grant.is_active_at(now))
    }

    /// The permission sets `environment` holds at `now`, each once: the ones attached to its
    /// principals and chosen for it, with the principal, then the ones approved on request
    /// that some principal still offers. What a set declares beyond permissions (environment
    /// variables, git configuration) applies through these.
    pub fn held_sets<'a>(
        &'a self,
        environment: &'a IsolatedEnvironment,
        now: Timestamp,
    ) -> Vec<(&'a PermissionSet, Option<Principal>)> {
        let mut seen = std::collections::BTreeSet::new();
        let mut held = Vec::new();
        for principal in self.principals(environment) {
            let Some(attachment) = self.attachments.get(&principal) else {
                continue;
            };
            for id in &attachment.granted {
                if let Some(set) = self.permission_sets.get(id)
                    && seen.insert(id.clone())
                {
                    held.push((set, Some(principal.clone())));
                }
            }
        }
        for id in &environment.permission_sets {
            if let Some(set) = self.permission_sets.get(id)
                && seen.insert(id.clone())
            {
                held.push((set, Some(environment.owner.clone())));
            }
        }
        for request in self.requests_of(environment) {
            let RequestState::Approved { expires_at, .. } = &request.state else {
                continue;
            };
            if expires_at.is_some_and(|expiry| expiry <= now)
                || !self.approval_stands(environment, request)
            {
                continue;
            }
            for item in &request.items {
                if let RequestedItem::Set(id) = item
                    && let Some(set) = self.permission_sets.get(id)
                    && self.offering_principal(environment, id).is_some()
                    && seen.insert(id.clone())
                {
                    held.push((set, None));
                }
            }
        }
        held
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
            .find(|grant| self.covers_domain(&grant.permission, name))
            .map_or(Decision::Deny(DenyReason::NoMatchingGrant), Decision::Allow)
    }

    /// Whether `environment` may call `tool` of the relayed MCP server `server`: any covering
    /// grant allows it.
    pub fn check_tool(
        &self,
        environment: &EnvironmentId,
        server: &McpServerId,
        tool: &str,
        now: Timestamp,
    ) -> Decision {
        let Some(environment) = self.environment(environment) else {
            return Decision::Deny(DenyReason::UnknownEnvironment);
        };
        self.effective_grants(environment, now)
            .find(|grant| {
                grant
                    .permission
                    .mcp()
                    .is_some_and(|access| access.allows(server, tool))
            })
            .map_or(Decision::Deny(DenyReason::NoMatchingGrant), Decision::Allow)
    }

    /// The roles towards GCP that `environment` holds now, in name order.
    pub fn gcp_roles(
        &self,
        environment: &IsolatedEnvironment,
        now: Timestamp,
    ) -> BTreeSet<GcpRole> {
        self.effective_grants(environment, now)
            .filter_map(|grant| grant.permission.gcp().cloned())
            .collect()
    }

    /// The roles at Warpgate that `environment` holds at `now`, each with when it ends by
    /// itself. A role ends when the last grant that gives it does: never, where a set of
    /// the environment's principals or one chosen for it gives the role, or an approval
    /// that does not run out; otherwise at the latest end among the approvals that give it.
    pub fn warpgate_roles(
        &self,
        environment: &IsolatedEnvironment,
        now: Timestamp,
    ) -> BTreeMap<WarpgateRole, Option<Timestamp>> {
        let mut roles: BTreeMap<WarpgateRole, Option<Timestamp>> = BTreeMap::new();
        for grant in self.effective_grants(environment, now) {
            let Some(role) = grant.permission.warpgate() else {
                continue;
            };
            let end = match &grant.provenance {
                Provenance::Static { .. } => None,
                Provenance::Approved { expires_at, .. } => *expires_at,
            };
            roles
                .entry(role.clone())
                .and_modify(|held| {
                    // No end outlasts every end.
                    *held = match (*held, end) {
                        (Some(one), Some(other)) => Some(one.max(other)),
                        _ => None,
                    }
                })
                .or_insert(end);
        }
        roles
    }

    /// The egresses `environment` may go out through at `now`, in name order: those the
    /// sets of its principals give, those chosen for it, and those approvals in force give.
    pub fn egresses(
        &self,
        environment: &IsolatedEnvironment,
        now: Timestamp,
    ) -> BTreeSet<EgressName> {
        self.effective_grants(environment, now)
            .filter_map(|grant| grant.permission.egress().cloned())
            .collect()
    }

    /// Whether `environment` may go out through `egress` now: the first grant that gives it.
    pub fn check_egress(
        &self,
        environment: &EnvironmentId,
        egress: &EgressName,
        now: Timestamp,
    ) -> Decision {
        let Some(environment) = self.environment(environment) else {
            return Decision::Deny(DenyReason::UnknownEnvironment);
        };
        self.effective_grants(environment, now)
            .find(|grant| grant.permission.egress() == Some(egress))
            .map_or(Decision::Deny(DenyReason::NoMatchingGrant), Decision::Allow)
    }

    /// Whether `environment` holds the GCP role `role` now.
    pub fn check_gcp_role(
        &self,
        environment: &EnvironmentId,
        role: &GcpRole,
        now: Timestamp,
    ) -> Decision {
        let Some(environment) = self.environment(environment) else {
            return Decision::Deny(DenyReason::UnknownEnvironment);
        };
        self.effective_grants(environment, now)
            .find(|grant| grant.permission.gcp() == Some(role))
            .map_or(Decision::Deny(DenyReason::NoMatchingGrant), Decision::Allow)
    }

    /// The audiences `environment` may have tokens signed for now, in name order.
    pub fn jwt_audiences(
        &self,
        environment: &IsolatedEnvironment,
        now: Timestamp,
    ) -> BTreeSet<JwtAudience> {
        self.effective_grants(environment, now)
            .filter_map(|grant| grant.permission.jwt().map(|access| access.audience.clone()))
            .collect()
    }

    /// The effective grants of `environment` that give it tokens for some audience.
    pub fn jwt_grants<'a>(
        &'a self,
        environment: &'a IsolatedEnvironment,
        now: Timestamp,
    ) -> impl Iterator<Item = Grant> + 'a {
        self.effective_grants(environment, now)
            .filter(|grant| grant.permission.jwt().is_some())
    }

    /// What a token for `audience` says about `environment` now: the claims of every grant
    /// that gives the audience, put together, and the sets they came from. Lists add up; a
    /// text two grants say differently is a conflict, and no token is made.
    pub fn jwt_identity(
        &self,
        environment: &EnvironmentId,
        audience: &JwtAudience,
        now: Timestamp,
    ) -> Result<JwtIdentity, JwtDenied> {
        let environment = self
            .environment(environment)
            .ok_or(JwtDenied::UnknownEnvironment)?;
        let mut identity = JwtIdentity {
            environment: environment.id.clone(),
            owner: environment.owner.clone(),
            groups: self.groups(environment),
            audience: audience.clone(),
            claims: Claims::new(),
            sets: BTreeSet::new(),
            expires_at: None,
        };
        let mut held = false;
        for grant in self.effective_grants(environment, now) {
            let Some(access) = grant.permission.jwt() else {
                continue;
            };
            if access.audience != *audience {
                continue;
            }
            held = true;
            merge_claims(&mut identity.claims, access.claims())
                .map_err(|claim| JwtDenied::Conflict { claim })?;
            match &grant.provenance {
                Provenance::Static { permission_set, .. } => {
                    identity.sets.insert(permission_set.clone());
                }
                Provenance::Approved {
                    expires_at,
                    permission_set,
                    ..
                } => {
                    identity.sets.extend(permission_set.clone());
                    if let Some(expiry) = expires_at {
                        identity.expires_at =
                            Some(identity.expires_at.map_or(*expiry, |e| e.min(*expiry)));
                    }
                }
            }
        }
        if held {
            Ok(identity)
        } else {
            Err(JwtDenied::NotHeld)
        }
    }

    /// Every token some effective grant puts into requests from `environment` to `name`, in
    /// the order of the grants.
    pub fn jwt_injections(
        &self,
        environment: &EnvironmentId,
        name: &DomainName,
        now: Timestamp,
    ) -> Vec<JwtInjected> {
        let Some(environment) = self.environment(environment) else {
            return Vec::new();
        };
        let mut found = Vec::new();
        for grant in self.effective_grants(environment, now) {
            let Some(access) = grant.permission.jwt() else {
                continue;
            };
            for injection in access.inject.iter().filter(|i| i.covers_host(name)) {
                found.push(JwtInjected {
                    audience: access.audience.clone(),
                    injection: injection.clone(),
                });
            }
        }
        found
    }

    /// The relayed MCP servers `environment` may use, with the tools allowed on each: the
    /// union over its grants.
    pub fn mcp_servers(
        &self,
        environment: &IsolatedEnvironment,
        now: Timestamp,
    ) -> BTreeMap<McpServerId, Tools> {
        let mut servers: BTreeMap<McpServerId, Tools> = BTreeMap::new();
        for grant in self.effective_grants(environment, now) {
            let Some(access) = grant.permission.mcp() else {
                continue;
            };
            servers
                .entry(access.server.clone())
                .and_modify(|tools| tools.add(&access.tools))
                .or_insert_with(|| access.tools.clone());
        }
        servers
    }

    /// Whether some `tcp` grant of `environment` names `name` now, on any port: such names
    /// are resolved to addresses that lead back to the proxy, since raw TCP carries no name.
    /// The server of an SSH key is such a name, and so is the bastion to an environment
    /// that holds a role there.
    pub fn tcp_covers(
        &self,
        environment: &EnvironmentId,
        name: &DomainName,
        now: Timestamp,
    ) -> bool {
        self.environment(environment).is_some_and(|environment| {
            self.effective_grants(environment, now)
                .any(|grant| self.covers_tcp_host(&grant.permission, name))
        })
    }

    /// The grant that lets `environment` open a raw TCP connection to `name` on `port` now.
    /// HTTP(S) grants do not answer here: ports 80 and 443 are decided by
    /// [`Self::access_mode`] first, and a TCP grant stands in only where that finds nothing.
    /// A role at the bastion is such a grant for where the bastion takes logins, once the
    /// policy has been told where that is.
    pub fn tcp_decision(
        &self,
        environment: &EnvironmentId,
        name: &DomainName,
        port: u16,
        now: Timestamp,
    ) -> Decision {
        let Some(environment) = self.environment(environment) else {
            return Decision::Deny(DenyReason::UnknownEnvironment);
        };
        self.effective_grants(environment, now)
            .find(|grant| self.allows_tcp(&grant.permission, name, port))
            .map(Decision::Allow)
            .unwrap_or(Decision::Deny(DenyReason::NoMatchingGrant))
    }

    /// The grant that lets `environment` open a raw TCP connection to `address` on `port` now:
    /// a `tcp` grant for that very address. No grant for names answers here, whatever the
    /// names resolve to. An address on a private network takes a grant the definitions
    /// declare ([`Grant::is_declared`]): the address asked for by itself grants nothing
    /// there, approved or not, so that no request opens a private network that the
    /// administrator did not.
    pub fn tcp_address_decision(
        &self,
        environment: &EnvironmentId,
        address: Ipv4Addr,
        port: u16,
        now: Timestamp,
    ) -> Decision {
        let Some(environment) = self.environment(environment) else {
            return Decision::Deny(DenyReason::UnknownEnvironment);
        };
        let declared_only = crate::on_a_private_network(address);
        self.effective_grants(environment, now)
            .filter(|grant| !declared_only || grant.is_declared())
            .find(|grant| {
                grant
                    .permission
                    .tcp()
                    .is_some_and(|access| access.allows_address(address, port))
            })
            .map_or(Decision::Deny(DenyReason::NoMatchingGrant), Decision::Allow)
    }

    /// The addresses on private networks that the definitions grant `environment` over raw
    /// TCP now, or let it ask for through a set, each with every port of it they name: where
    /// an environment that is not behind ProxyBox leads connections to it, which decides on
    /// each as ever ([`tcp_address_decision`](Self::tcp_address_decision)). An address asked
    /// for by itself is none of them.
    pub fn private_tcp_addresses(
        &self,
        environment: &IsolatedEnvironment,
        now: Timestamp,
    ) -> BTreeMap<Ipv4Addr, crate::Ports> {
        let held: Vec<Permission> = self
            .effective_grants(environment, now)
            .filter(Grant::is_declared)
            .map(|grant| grant.permission)
            .collect();
        let offered = self
            .requestable_sets(environment)
            .flat_map(|set| set.permissions.iter());
        let mut parts: BTreeMap<Ipv4Addr, Vec<String>> = BTreeMap::new();
        for access in held.iter().chain(offered).filter_map(Permission::tcp) {
            if let Some(address) = access
                .address()
                .filter(|address| crate::on_a_private_network(*address))
            {
                parts
                    .entry(address)
                    .or_default()
                    .extend(access.ports.parts());
            }
        }
        parts
            .into_iter()
            .map(|(address, parts)| {
                let ports = crate::Ports::parse(&parts).expect("the parts of ports that parsed");
                (address, ports)
            })
            .collect()
    }

    /// The grant under which `environment` may look the environment `other` up by name now:
    /// an access that covers `other`, whatever its ports. `other` has to be there, with the
    /// owner the access says.
    pub fn environment_covered(
        &self,
        environment: &EnvironmentId,
        other: &EnvironmentId,
        now: Timestamp,
    ) -> Result<Grant, EnvironmentDenied> {
        let Some(environment) = self.environment(environment) else {
            return Err(EnvironmentDenied::UnknownEnvironment);
        };
        let there = self.environment(other);
        let mut named = false;
        for grant in self.effective_grants(environment, now) {
            let Some(access) = grant.permission.environment() else {
                continue;
            };
            if there.is_some_and(|other| access.covers(other)) {
                return Ok(grant);
            }
            named |= access.names(other);
        }
        Err(if named {
            EnvironmentDenied::NotThere
        } else {
            EnvironmentDenied::NoMatchingGrant
        })
    }

    /// Whether `environment` may connect to `port` of the environment `other` now, and where
    /// that connection goes. Two things are needed: an access of `environment` that covers
    /// `other`, as it is now, and the port; and `other` opening the port.
    pub fn environment_decision(
        &self,
        environment: &EnvironmentId,
        other: &EnvironmentId,
        port: u16,
        now: Timestamp,
    ) -> EnvironmentDecision {
        let Some(environment) = self.environment(environment) else {
            return EnvironmentDecision::Deny(EnvironmentDenied::UnknownEnvironment);
        };
        let there = self.environment(other);
        let (mut named, mut covered) = (false, false);
        let mut allowed = None;
        for grant in self.effective_grants(environment, now) {
            let Some(access) = grant.permission.environment() else {
                continue;
            };
            if !there.is_some_and(|other| access.covers(other)) {
                named |= access.names(other);
                continue;
            }
            covered = true;
            if access.ports.contains(port) {
                allowed = Some(grant);
                break;
            }
        }
        let denied = match (allowed, there) {
            (Some(grant), Some(other)) => match other.serve.get(&port) {
                Some(to) => return EnvironmentDecision::Allow { grant, to: *to },
                None => EnvironmentDenied::NotServed,
            },
            _ if covered => EnvironmentDenied::PortNotGranted,
            _ if named => EnvironmentDenied::NotThere,
            _ => EnvironmentDenied::NoMatchingGrant,
        };
        EnvironmentDecision::Deny(denied)
    }

    /// The other environments `environment` reaches now, in the order of their names: each
    /// one an access of it covers, as that one is now, with the ports open to it there.
    pub fn reached_environments<'a>(
        &'a self,
        environment: &IsolatedEnvironment,
        now: Timestamp,
    ) -> Vec<ReachedEnvironment<'a>> {
        let accesses: Vec<EnvironmentAccess> = self
            .effective_grants(environment, now)
            .filter_map(|grant| grant.permission.environment().cloned())
            .collect();
        if accesses.is_empty() {
            return Vec::new();
        }
        self.environments
            .values()
            .filter(|other| other.id != environment.id)
            .filter_map(|other| {
                let covering: Vec<&EnvironmentAccess> = accesses
                    .iter()
                    .filter(|access| access.covers(other))
                    .collect();
                if covering.is_empty() {
                    return None;
                }
                let ports = other
                    .serve
                    .keys()
                    .copied()
                    .filter(|port| covering.iter().any(|access| access.ports.contains(*port)))
                    .collect();
                Some(ReachedEnvironment {
                    environment: other,
                    ports,
                })
            })
            .collect()
    }

    /// How a connection from `environment` to `name` over HTTP(S) is to be handled: passed
    /// through whole when some grant allows the host without limits and nothing is injected
    /// into its requests, intercepted when only limited grants cover it or a secret goes into
    /// its requests, refused when no grant covers it.
    pub fn access_mode(
        &self,
        environment: &EnvironmentId,
        name: &DomainName,
        now: Timestamp,
    ) -> AccessMode {
        let Some(environment) = self.environment(environment) else {
            return AccessMode::Deny(DenyReason::UnknownEnvironment);
        };
        let mut unrestricted = None;
        let mut limited = None;
        let mut pinned = None;
        let mut injected = false;
        for grant in self.effective_grants(environment, now) {
            match &grant.permission {
                Permission::Http(access) if access.covers_host(name) => {
                    if access.is_unrestricted() {
                        unrestricted.get_or_insert(grant);
                    } else {
                        limited.get_or_insert(grant);
                    }
                }
                Permission::GcpHost(domain) if domain.matches(name) => {
                    pinned.get_or_insert(grant);
                }
                Permission::Secret { inject, .. }
                    if inject.iter().any(|injection| injection.covers_host(name)) =>
                {
                    injected = true;
                }
                Permission::Jwt(access)
                    if access
                        .inject
                        .iter()
                        .any(|injection| injection.covers_host(name)) =>
                {
                    injected = true;
                }
                _ => {}
            }
        }
        // Pinned credentials take looking at every request, whatever else allows the host.
        if let Some(grant) = pinned {
            return AccessMode::Intercept(grant);
        }
        match (unrestricted, limited) {
            (Some(grant), _) if !injected => AccessMode::Tunnel(grant),
            // Putting the secret into the requests takes looking at them.
            (Some(grant), _) => AccessMode::Intercept(grant),
            (None, Some(grant)) => AccessMode::Intercept(grant),
            (None, None) => AccessMode::Deny(DenyReason::NoMatchingGrant),
        }
    }

    /// Every secret some effective grant puts into requests from `environment` to `name`, in
    /// the order of the grants: the owner's sets, then the groups', then approvals. Which one
    /// wins when two name the same header is for the caller to decide.
    pub fn injections(
        &self,
        environment: &EnvironmentId,
        name: &DomainName,
        now: Timestamp,
    ) -> Vec<Injected> {
        let Some(environment) = self.environment(environment) else {
            return Vec::new();
        };
        let mut found = Vec::new();
        for grant in self.effective_grants(environment, now) {
            let Permission::Secret {
                secret,
                scope,
                inject,
                ssh: _,
            } = &grant.permission
            else {
                continue;
            };
            for injection in inject.iter().filter(|i| i.covers_host(name)) {
                found.push(Injected {
                    secret: secret.clone(),
                    scope: scope.clone(),
                    injection: injection.clone(),
                    provenance: grant.provenance.clone(),
                });
            }
        }
        found
    }

    /// Whether `environment` may send a `method` request for `path` to `name`: any covering
    /// grant allows it.
    pub fn check_request(
        &self,
        environment: &EnvironmentId,
        name: &DomainName,
        method: &str,
        path: &str,
        now: Timestamp,
    ) -> Decision {
        let Some(environment) = self.environment(environment) else {
            return Decision::Deny(DenyReason::UnknownEnvironment);
        };
        self.effective_grants(environment, now)
            .find(|grant| {
                grant
                    .permission
                    .http()
                    .is_some_and(|access| access.covers_request(name, method, path))
                    || grant
                        .permission
                        .gcp_host()
                        .is_some_and(|domain| domain.matches(name))
            })
            .map_or(Decision::Deny(DenyReason::NoMatchingGrant), Decision::Allow)
    }

    /// The grant that lets `environment` connect to the Cloud SQL instance `instance` now,
    /// through its connectors.
    pub fn cloudsql_decision(
        &self,
        environment: &EnvironmentId,
        instance: &CloudSqlInstance,
        now: Timestamp,
    ) -> Decision {
        let Some(environment) = self.environment(environment) else {
            return Decision::Deny(DenyReason::UnknownEnvironment);
        };
        self.effective_grants(environment, now)
            .find(|grant| grant.permission.cloudsql() == Some(instance))
            .map_or(Decision::Deny(DenyReason::NoMatchingGrant), Decision::Allow)
    }

    /// Whether some grant of `environment` pins Google's credentials on `name` now: requests
    /// to it carry only credentials that came out of the environment's own GCP tokens.
    pub fn pins_gcp_credentials(
        &self,
        environment: &EnvironmentId,
        name: &DomainName,
        now: Timestamp,
    ) -> bool {
        self.environment(environment).is_some_and(|environment| {
            self.effective_grants(environment, now).any(|grant| {
                grant
                    .permission
                    .gcp_host()
                    .is_some_and(|domain| domain.matches(name))
            })
        })
    }
}

/// What each principal reaches by following `named` all the way: the groups it names, the
/// ones they name, and so on. A group that so reaches itself is refused: nothing would come
/// of it, and it is a mistake more likely than a meaning.
/// What kind of permission `permission` is, in a request's words.
fn permission_kind(permission: &Permission) -> &'static str {
    match permission {
        Permission::Http(_) => "domain",
        Permission::Secret { .. } => "a secret",
        Permission::Mcp(_) => "an MCP server",
        Permission::Tcp(_) => "raw TCP",
        Permission::Gcp(_) => "a GCP role",
        Permission::GcpHost(_) => "a GCP host",
        Permission::Jwt(_) => "a jwt audience",
        Permission::Environment(_) => "other environments",
        Permission::Warpgate(_) => "a Warpgate role",
        Permission::Egress(_) => "an egress",
        Permission::CloudSql(_) => "a Cloud SQL instance",
    }
}

fn reached(
    named: &BTreeMap<Principal, BTreeSet<GroupId>>,
) -> Result<BTreeMap<Principal, BTreeSet<GroupId>>, PolicyError> {
    let mut all = BTreeMap::new();
    for (principal, groups) in named {
        let mut found: BTreeSet<GroupId> = BTreeSet::new();
        let mut pending: Vec<&GroupId> = groups.iter().collect();
        while let Some(group) = pending.pop() {
            if !found.insert(group.clone()) {
                continue;
            }
            if let Some(further) = named.get(&Principal::Group(group.clone())) {
                pending.extend(further);
            }
        }
        if let Principal::Group(group) = principal
            && found.contains(group)
        {
            return Err(PolicyError::AdditionalGroupCycle(way_back(named, group)));
        }
        if !found.is_empty() {
            all.insert(principal.clone(), found);
        }
    }
    Ok(all)
}

/// A way from `group` back to itself along `named`, both ends included; for the error.
fn way_back(named: &BTreeMap<Principal, BTreeSet<GroupId>>, group: &GroupId) -> Vec<GroupId> {
    fn walk(
        named: &BTreeMap<Principal, BTreeSet<GroupId>>,
        target: &GroupId,
        path: &mut Vec<GroupId>,
        seen: &mut BTreeSet<GroupId>,
    ) -> bool {
        let at = path.last().expect("the path starts at the group").clone();
        for next in named.get(&Principal::Group(at)).into_iter().flatten() {
            if next == target {
                path.push(next.clone());
                return true;
            }
            if seen.insert(next.clone()) {
                path.push(next.clone());
                if walk(named, target, path, seen) {
                    return true;
                }
                path.pop();
            }
        }
        false
    }
    let mut path = vec![group.clone()];
    walk(named, group, &mut path, &mut BTreeSet::new());
    path
}

/// A secret some grant puts into requests to a host: what to inject, and under which grant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Injected {
    pub secret: SecretRef,
    pub scope: Scope,
    pub injection: Injection,
    pub provenance: Provenance,
}

/// A token some grant puts into requests to a host: for which audience, and where.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JwtInjected {
    pub audience: JwtAudience,
    pub injection: Injection,
}

/// What a token says about an environment, besides who signed it and when.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JwtIdentity {
    pub environment: EnvironmentId,
    pub owner: Principal,
    pub groups: BTreeSet<GroupId>,
    pub audience: JwtAudience,
    /// What the sets add, put together.
    pub claims: Claims,
    /// The sets the audience came from, by name; a permission approved on its own names none.
    pub sets: BTreeSet<PermissionSetId>,
    /// When the first of the approvals behind the token ends, if any does: the token must
    /// not outlive it.
    pub expires_at: Option<Timestamp>,
}

/// Why no token is made.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum JwtDenied {
    #[error("the environment is not known")]
    UnknownEnvironment,
    #[error("no grant gives this audience")]
    NotHeld,
    #[error("the sets held say different things in the claim {claim:?}")]
    Conflict { claim: String },
}

/// How the proxy handles a connection to a host.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum AccessMode {
    /// Pass the connection through untouched; the grant allows the host as a whole.
    Tunnel(Grant),
    /// Look inside: only limited grants cover the host. The first of them, for the record.
    Intercept(Grant),
    Deny(DenyReason),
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
            selectable: Vec::new(),
        }
    }

    fn alice() -> UserId {
        UserId::new("alice").unwrap()
    }

    fn request_id(value: &str) -> RequestId {
        RequestId::new(value).unwrap()
    }

    fn exact(domain: &str) -> Permission {
        Permission::domain(DomainMatcher::Exact(name(domain)))
    }

    fn request(id: &str, env: &str, items: Vec<RequestedItem>) -> PermissionRequest {
        PermissionRequest::new(request_id(id), env_id(env), items, "because", None, now()).unwrap()
    }

    fn suffix_set(id: &str, domains: &[&str]) -> PermissionSet {
        PermissionSet::new(
            set_id(id),
            domains
                .iter()
                .map(|d| Permission::domain(DomainMatcher::Suffix(name(d))))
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
    fn access_mode_tunnels_whole_hosts_and_intercepts_limited_ones() {
        use crate::HttpAccess;
        let limited = |id: &str, domain: &str, methods: &[&str]| {
            PermissionSet::new(
                set_id(id),
                vec![Permission::Http(
                    HttpAccess::from_parts(
                        domain,
                        Some(&methods.iter().map(|m| m.to_string()).collect::<Vec<_>>()),
                        Some(&["/repos/**".to_owned()]),
                    )
                    .unwrap(),
                )],
            )
        };
        let policy = Policy::new(
            vec![
                suffix_set("whole", &["example.com"]),
                limited("readonly", "api.github.com", &["GET", "HEAD"]),
                limited("issues", "api.github.com", &["POST"]),
                limited("narrow", "example.com", &["GET"]),
            ],
            BTreeMap::from([(
                user("alice"),
                granted(&["whole", "readonly", "issues", "narrow"]),
            )]),
            vec![environment("dev", user("alice"), &[])],
        )
        .unwrap();
        let dev = env_id("dev");

        // A whole-host grant wins over a limited one for the same host.
        assert!(matches!(
            policy.access_mode(&dev, &name("example.com"), now()),
            AccessMode::Tunnel(_)
        ));
        assert!(matches!(
            policy.access_mode(&dev, &name("api.github.com"), now()),
            AccessMode::Intercept(_)
        ));
        assert_eq!(
            policy.access_mode(&dev, &name("example.org"), now()),
            AccessMode::Deny(DenyReason::NoMatchingGrant)
        );
        assert_eq!(
            policy.access_mode(&env_id("nope"), &name("example.com"), now()),
            AccessMode::Deny(DenyReason::UnknownEnvironment)
        );
        // DNS still answers for limited hosts.
        assert!(matches!(
            policy.check_domain(&dev, &name("api.github.com"), now()),
            Decision::Allow(_)
        ));

        // Requests are allowed if any covering grant allows them.
        let check = |method: &str, path: &str| {
            matches!(
                policy.check_request(&dev, &name("api.github.com"), method, path, now()),
                Decision::Allow(_)
            )
        };
        assert!(check("GET", "/repos/x"));
        assert!(check("POST", "/repos/x/issues"));
        assert!(!check("DELETE", "/repos/x"));
        assert!(!check("GET", "/user"));
        assert!(matches!(
            policy.check_request(&dev, &name("example.com"), "DELETE", "/anything", now()),
            Decision::Allow(_)
        ));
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

    fn group_ids(names: &[&str]) -> BTreeSet<GroupId> {
        names.iter().map(|g| GroupId::new(*g).unwrap()).collect()
    }

    /// A set that allows `domain` and asks for the secret `notes-key`.
    fn with_notes_key(id: &str, domain: &str) -> PermissionSet {
        let mut set = suffix_set(id, &[domain]);
        set.secrets.push(crate::SecretParameter::new(
            SecretName::new("notes-key").unwrap(),
        ));
        set
    }

    /// The group `notes` (member carol) keeps `notes-key` and lends it with `notes`; on
    /// request, with `notes-write`. It draws on `base` in turn. alice and the group
    /// `agent-a` (member alice) draw on `notes`. `dev` is alice's, `agent` is agent-a's,
    /// `other` is bob's, and `guest` is bob's and names agent-a itself.
    fn drawing_policy() -> Policy {
        Policy::build(
            vec![
                suffix_set("nodejs", &["npmjs.org"]),
                with_notes_key("notes", "notes.example"),
                with_notes_key("notes-write", "write.notes.example"),
                suffix_set("notes-extra", &["extra.notes.example"]),
                suffix_set("base", &["base.example"]),
            ],
            BTreeMap::from([
                (user("alice"), granted(&["nodejs"])),
                (user("bob"), granted(&[])),
                (user("carol"), granted(&[])),
                (group("agent-a"), granted(&[])),
                (
                    group("notes"),
                    Attachment {
                        granted: vec![set_id("notes")],
                        requestable: vec![set_id("notes-write")],
                        selectable: vec![set_id("notes-extra")],
                    },
                ),
                (group("base"), granted(&["base"])),
            ]),
            vec![
                environment("dev", user("alice"), &[]),
                environment("agent", group("agent-a"), &[]),
                environment("other", user("bob"), &[]),
                environment("guest", user("bob"), &["agent-a"]),
            ],
            declare(&[
                ("group:notes", &["notes-key"]),
                ("user:alice", &["notes-key"]),
            ]),
            BTreeMap::from([
                (GroupId::new("agent-a").unwrap(), BTreeSet::from([alice()])),
                (
                    GroupId::new("notes").unwrap(),
                    BTreeSet::from([UserId::new("carol").unwrap()]),
                ),
            ]),
            BTreeMap::from([
                (user("alice"), group_ids(&["notes"])),
                (group("agent-a"), group_ids(&["notes"])),
                (group("notes"), group_ids(&["base"])),
            ]),
        )
        .unwrap()
    }

    #[test]
    fn what_a_principal_draws_on_every_environment_of_it_uses() {
        let policy = drawing_policy();
        let environment = |id: &str| policy.environment(&env_id(id)).unwrap();

        // Through the owner, through a group the environment names, and on from each.
        assert_eq!(
            policy.groups(environment("dev")),
            group_ids(&["base", "notes"])
        );
        assert_eq!(
            policy.principals(environment("dev")),
            vec![user("alice"), group("base"), group("notes")]
        );
        assert_eq!(
            policy.principals(environment("agent")),
            vec![group("agent-a"), group("base"), group("notes")]
        );
        assert_eq!(
            policy.groups(environment("guest")),
            group_ids(&["agent-a", "base", "notes"])
        );
        assert_eq!(policy.principals(environment("other")), vec![user("bob")]);

        for id in ["dev", "agent", "guest"] {
            match policy.check_domain(&env_id(id), &name("notes.example"), now()) {
                Decision::Allow(grant) => assert_eq!(
                    grant.provenance,
                    Provenance::Static {
                        permission_set: set_id("notes"),
                        principal: group("notes"),
                    },
                    "{id}"
                ),
                other => panic!("{id}: expected allow, got {other:?}"),
            }
            assert!(
                policy
                    .check_domain(&env_id(id), &name("base.example"), now())
                    .is_allowed(),
                "{id}"
            );
        }
        for domain in ["notes.example", "base.example"] {
            assert!(
                !policy
                    .check_domain(&env_id("other"), &name(domain), now())
                    .is_allowed(),
                "{domain}"
            );
        }
        // What alice has stays alice's: the agent's environment has none of it.
        assert!(
            policy
                .check_domain(&env_id("dev"), &name("npmjs.org"), now())
                .is_allowed()
        );
        assert!(
            !policy
                .check_domain(&env_id("agent"), &name("npmjs.org"), now())
                .is_allowed()
        );

        // The key lent is the group's, whoever draws on the group: alice's own of that
        // name is asked for by no set of hers.
        let notes_key = SecretName::new("notes-key").unwrap();
        for id in ["dev", "agent", "guest"] {
            let secrets: Vec<String> = policy
                .secret_grants(environment(id), now())
                .map(|grant| grant.permission.to_string())
                .collect();
            assert_eq!(secrets, ["secret group:notes/notes-key"], "{id}");
            assert_eq!(
                policy.resolve_secret(environment(id), &notes_key, now()),
                Ok(secret("group:notes/notes-key")),
                "{id}"
            );
        }
        assert_eq!(policy.secret_grants(environment("other"), now()).count(), 0);
    }

    #[test]
    fn drawing_on_a_group_lends_what_it_has_and_nothing_of_who_decides() {
        let mut policy = drawing_policy();
        let carol = UserId::new("carol").unwrap();
        let ids = |sets: Vec<&PermissionSet>| -> Vec<String> {
            sets.iter().map(|set| set.id.to_string()).collect()
        };
        {
            let environment = |id: &str| policy.environment(&env_id(id)).unwrap();
            // The owner decides, or the owning group's members. The members of a group
            // drawn on decide nothing here.
            assert_eq!(policy.approvers(environment("dev")), vec![&alice()]);
            assert_eq!(policy.approvers(environment("agent")), vec![&alice()]);

            // What the group makes requestable can be asked for. What it may choose for
            // its own environments is not these environments' to have.
            for id in ["dev", "agent"] {
                assert_eq!(
                    ids(policy.requestable_sets(environment(id)).collect()),
                    ["notes-write"],
                    "{id}"
                );
                assert!(!policy.selectable_for(environment(id), &set_id("notes-extra")));
            }
            assert!(
                policy
                    .requestable_sets(environment("other"))
                    .next()
                    .is_none()
            );
        }

        policy
            .submit_request(request(
                "r1",
                "agent",
                vec![RequestedItem::Set(set_id("notes-write"))],
            ))
            .unwrap();
        assert_eq!(
            policy.approve_request(&request_id("r1"), &carol, now(), None),
            Err(PolicyError::NotAnApprover {
                request: request_id("r1"),
                user: carol,
            })
        );
        policy
            .approve_request(&request_id("r1"), &alice(), now(), None)
            .unwrap();
        assert!(
            policy
                .check_domain(&env_id("agent"), &name("write.notes.example"), now())
                .is_allowed()
        );
        // The set approved is bound to the group that offers it.
        let agent = policy.environment(&env_id("agent")).unwrap();
        assert!(policy.secret_grants(agent, now()).any(|grant| {
            grant.permission.to_string() == "secret group:notes/notes-key"
                && matches!(grant.provenance, Provenance::Approved { .. })
        }));
        assert_eq!(
            policy
                .held_sets(agent, now())
                .into_iter()
                .map(|(set, principal)| (set.id.to_string(), principal))
                .collect::<Vec<_>>(),
            vec![
                ("base".to_owned(), Some(group("base"))),
                ("notes".to_owned(), Some(group("notes"))),
                ("notes-write".to_owned(), None),
            ]
        );

        // A secret of a group drawn on can be asked for on its own; another's cannot.
        let ask = |id: &str, environment: &str, secret: &str| {
            request(
                id,
                environment,
                vec![RequestedItem::Permission(Permission::Secret {
                    secret: secret.parse().unwrap(),
                    scope: crate::Scope::new(),
                    inject: Vec::new(),
                    ssh: Vec::new(),
                })],
            )
        };
        policy
            .submit_request(ask("r2", "dev", "group:notes/notes-key"))
            .unwrap();
        assert!(matches!(
            policy.submit_request(ask("r3", "other", "group:notes/notes-key")),
            Err(PolicyError::SecretNotAvailable { .. })
        ));
        // By its bare name alice's own comes first, as with any group of hers.
        let dev = policy.environment(&env_id("dev")).unwrap();
        assert_eq!(
            policy.resolve_declared_secret(dev, &SecretName::new("notes-key").unwrap()),
            Ok(secret("user:alice/notes-key"))
        );
    }

    #[test]
    fn a_secret_approved_by_itself_is_lent_while_its_owner_is_still_drawn_on() {
        // `dev` is `owner`'s; alice draws on notes or does not.
        let build = |owner: Principal, drawing: bool| {
            Policy::build(
                Vec::new(),
                BTreeMap::from([
                    (user("alice"), granted(&[])),
                    (user("bob"), granted(&[])),
                    (group("notes"), granted(&[])),
                ]),
                vec![environment("dev", owner, &[])],
                declare(&[("group:notes", &["notes-key"]), ("user:alice", &["token"])]),
                BTreeMap::new(),
                if drawing {
                    BTreeMap::from([(user("alice"), group_ids(&["notes"]))])
                } else {
                    BTreeMap::new()
                },
            )
            .unwrap()
        };
        let lent = |policy: &Policy| -> Vec<String> {
            policy
                .secret_grants(policy.environment(&env_id("dev")).unwrap(), now())
                .map(|grant| grant.permission.to_string())
                .collect()
        };
        let ask = |id: &str, secret: &str| {
            request(
                id,
                "dev",
                vec![RequestedItem::Permission(Permission::Secret {
                    secret: secret.parse().unwrap(),
                    scope: crate::Scope::new(),
                    inject: Vec::new(),
                    ssh: Vec::new(),
                })],
            )
        };

        let mut policy = build(user("alice"), true);
        for (id, secret) in [("r1", "group:notes/notes-key"), ("r2", "user:alice/token")] {
            policy.submit_request(ask(id, secret)).unwrap();
            policy
                .approve_request(&request_id(id), &alice(), now(), None)
                .unwrap();
        }
        assert_eq!(
            lent(&policy),
            ["secret group:notes/notes-key", "secret user:alice/token"]
        );
        let approved: Vec<PermissionRequest> = policy.requests().cloned().collect();
        let restored = |mut policy: Policy| {
            for request in &approved {
                policy.restore_request(request.clone()).unwrap();
            }
            policy
        };

        // The definitions change and the approvals are put back as they were.
        assert_eq!(lent(&restored(build(user("alice"), true))).len(), 2);
        // alice no longer draws on notes: its key is no longer lent, hers still is.
        let without = restored(build(user("alice"), false));
        assert_eq!(lent(&without), ["secret user:alice/token"]);
        assert_eq!(without.requests().count(), 2, "kept as history");
        // The name `dev` is now an environment of bob's: nothing of alice's comes with it.
        assert!(lent(&restored(build(user("bob"), true))).is_empty());
    }

    #[test]
    fn a_set_a_group_drawn_on_may_choose_is_not_the_environment_s_to_choose() {
        let mut dev = environment("dev", user("alice"), &[]);
        dev.permission_sets = vec![set_id("extra")];
        let error = Policy::build(
            vec![suffix_set("extra", &["extra.example"])],
            BTreeMap::from([
                (user("alice"), granted(&[])),
                (
                    group("notes"),
                    Attachment {
                        granted: Vec::new(),
                        requestable: Vec::new(),
                        selectable: vec![set_id("extra")],
                    },
                ),
            ]),
            vec![dev],
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::from([(user("alice"), group_ids(&["notes"]))]),
        )
        .unwrap_err();
        assert_eq!(
            error,
            PolicyError::NotSelectable {
                environment: env_id("dev"),
                owner: user("alice"),
                permission_set: set_id("extra"),
            }
        );
    }

    #[test]
    fn additional_groups_are_declared_groups_that_do_not_lead_back() {
        let build = |additional: &[(Principal, &[&str])]| {
            Policy::build(
                Vec::new(),
                BTreeMap::from([
                    (user("alice"), granted(&[])),
                    (group("a"), granted(&[])),
                    (group("b"), granted(&[])),
                    (group("c"), granted(&[])),
                    (group("d"), granted(&[])),
                ]),
                vec![environment("dev", user("alice"), &[])],
                BTreeMap::new(),
                BTreeMap::new(),
                additional
                    .iter()
                    .map(|(principal, groups)| (principal.clone(), group_ids(groups)))
                    .collect(),
            )
        };
        let id = |name: &str| GroupId::new(name).unwrap();

        assert_eq!(
            build(&[(user("alice"), &["ghosts"])]).unwrap_err(),
            PolicyError::UnknownAdditionalGroup {
                principal: user("alice"),
                group: id("ghosts"),
            }
        );
        assert_eq!(
            build(&[(user("dave"), &["a"])]).unwrap_err(),
            PolicyError::UndeclaredPrincipal(user("dave"))
        );
        assert_eq!(
            build(&[(group("ghosts"), &["a"])]).unwrap_err(),
            PolicyError::UndeclaredPrincipal(group("ghosts"))
        );

        // Straight back, and the long way round; alice is not what is wrong.
        let error = build(&[(group("a"), &["a"])]).unwrap_err();
        assert_eq!(
            error,
            PolicyError::AdditionalGroupCycle(vec![id("a"), id("a")])
        );
        assert_eq!(
            error.to_string(),
            "group a: its additional groups lead back to itself (a -> a)"
        );
        let error = build(&[
            (user("alice"), &["a"]),
            (group("a"), &["d", "b"]),
            (group("b"), &["c"]),
            (group("c"), &["a"]),
        ])
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "group a: its additional groups lead back to itself (a -> b -> c -> a)"
        );

        // Two ways to one group are no circle, and the group comes once.
        let policy = build(&[
            (user("alice"), &["a"]),
            (group("a"), &["b", "c"]),
            (group("b"), &["d"]),
            (group("c"), &["d"]),
        ])
        .unwrap();
        let dev = policy.environment(&env_id("dev")).unwrap();
        assert_eq!(
            policy.principals(dev),
            vec![
                user("alice"),
                group("a"),
                group("b"),
                group("c"),
                group("d")
            ]
        );
    }

    #[test]
    fn a_group_named_twice_over_is_used_once() {
        // `dev` names infra, which alice draws on as well; infra owns `shared` and is named
        // there again.
        let policy = Policy::build(
            vec![suffix_set("cloud", &["amazonaws.com"])],
            BTreeMap::from([
                (user("alice"), granted(&[])),
                (group("infra"), granted(&["cloud"])),
            ]),
            vec![
                environment("dev", user("alice"), &["infra"]),
                environment("shared", group("infra"), &["infra"]),
            ],
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::from([(user("alice"), group_ids(&["infra"]))]),
        )
        .unwrap();
        for (id, principals) in [
            ("dev", vec![user("alice"), group("infra")]),
            ("shared", vec![group("infra")]),
        ] {
            let environment = policy.environment(&env_id(id)).unwrap();
            assert_eq!(policy.principals(environment), principals, "{id}");
            assert_eq!(
                policy.effective_grants(environment, now()).count(),
                1,
                "{id}"
            );
        }
    }

    #[test]
    fn a_token_names_every_group_the_environment_draws_on() {
        use crate::JwtAccess;
        let audience = JwtAudience::new("wiki").unwrap();
        let wiki = PermissionSet::new(
            set_id("wiki"),
            vec![Permission::Jwt(
                JwtAccess::new(audience.clone(), Claims::new(), Vec::new()).unwrap(),
            )],
        );
        // `dev` names team; alice, its owner, draws on docs, which lends the audience.
        let policy = Policy::build(
            vec![wiki],
            BTreeMap::from([
                (user("alice"), granted(&[])),
                (group("team"), granted(&[])),
                (group("docs"), granted(&["wiki"])),
            ]),
            vec![environment("dev", user("alice"), &["team"])],
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::from([(user("alice"), group_ids(&["docs"]))]),
        )
        .unwrap();
        let identity = policy
            .jwt_identity(&env_id("dev"), &audience, now())
            .unwrap();
        assert_eq!(identity.owner, user("alice"));
        assert_eq!(identity.groups, group_ids(&["docs", "team"]));
        assert_eq!(identity.sets, BTreeSet::from([set_id("wiki")]));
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
                    selectable: Vec::new(),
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
        assert_eq!(
            policy
                .requests_of(policy.environment(&env_id("dev")).unwrap())
                .count(),
            1
        );
    }

    #[test]
    fn a_submission_is_checked_without_being_recorded() {
        let mut policy = policy();
        let ad_hoc = || vec![RequestedItem::Permission(exact("example.com"))];
        // What the check says is what submitting does, on a policy of its own.
        let checked = |policy: &Policy, request: PermissionRequest| {
            let checked = policy.check_submission(&request);
            assert_eq!(policy.clone().submit_request(request), checked);
            checked
        };

        // A request that would be recorded is said to be one, as often as it is asked, and
        // is not recorded by that.
        assert_eq!(checked(&policy, request("r1", "dev", ad_hoc())), Ok(()));
        assert_eq!(checked(&policy, request("r1", "dev", ad_hoc())), Ok(()));
        assert!(policy.request(&request_id("r1")).is_none());
        assert_eq!(policy.requests().count(), 0);

        // One that would be refused is refused for the same reason.
        assert_eq!(
            checked(&policy, request("r1", "ghost", ad_hoc())),
            Err(PolicyError::UnknownEnvironment(env_id("ghost")))
        );
        for set in ["nodejs", "cloud"] {
            let error = checked(
                &policy,
                request("r1", "dev", vec![RequestedItem::Set(set_id(set))]),
            )
            .unwrap_err();
            assert!(
                matches!(error, PolicyError::NotRequestable { ref permission_set, .. } if *permission_set == set_id(set)),
                "{error}"
            );
        }
        let mut decided = request("r2", "dev", ad_hoc());
        decided.expire().unwrap();
        assert!(matches!(
            checked(&policy, decided),
            Err(PolicyError::Request(RequestError::NotPending(_)))
        ));
        policy
            .submit_request(request("r1", "dev", ad_hoc()))
            .unwrap();
        assert_eq!(
            checked(&policy, request("r1", "dev", ad_hoc())),
            Err(PolicyError::DuplicateRequest(request_id("r1")))
        );
        assert_eq!(policy.requests().count(), 1);
    }

    /// The fixture plus users bob and carol, with `infra` having `members`.
    fn policy_with_members(members: &[&str]) -> Policy {
        Policy::build(
            vec![
                suffix_set("nodejs", &["npmjs.org", "nodejs.org"]),
                suffix_set("cloud", &["amazonaws.com"]),
            ],
            BTreeMap::from([
                (user("alice"), granted(&["nodejs"])),
                (user("bob"), granted(&[])),
                (user("carol"), granted(&[])),
                (group("infra"), granted(&["cloud"])),
            ]),
            vec![
                environment("dev", user("alice"), &[]),
                environment("shared", group("infra"), &[]),
                environment("dev-plus", user("alice"), &["infra"]),
            ],
            BTreeMap::new(),
            BTreeMap::from([(
                GroupId::new("infra").unwrap(),
                members.iter().map(|m| UserId::new(*m).unwrap()).collect(),
            )]),
            BTreeMap::new(),
        )
        .unwrap()
    }

    #[test]
    fn only_the_owner_decides_requests_from_a_user_s_environment() {
        let mut policy = policy();
        let ad_hoc = || vec![RequestedItem::Permission(exact("example.com"))];
        policy
            .submit_request(request("r1", "dev", ad_hoc()))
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
            policy.approvers(policy.environment(&env_id("dev")).unwrap()),
            vec![&alice()]
        );
    }

    #[test]
    fn any_member_of_the_owning_group_decides() {
        let ad_hoc = || vec![RequestedItem::Permission(exact("example.com"))];
        // A group without members owns `shared`: nobody could approve, so nothing is taken.
        let mut policy = policy();
        assert_eq!(
            policy.submit_request(request("r2", "shared", ad_hoc())),
            Err(PolicyError::NoApprover(env_id("shared")))
        );

        let mut policy = policy_with_members(&["carol", "bob"]);
        let bob = UserId::new("bob").unwrap();
        let carol = UserId::new("carol").unwrap();
        assert_eq!(
            policy.approvers(policy.environment(&env_id("shared")).unwrap()),
            vec![&bob, &carol]
        );
        policy
            .submit_request(request("r2", "shared", ad_hoc()))
            .unwrap();
        assert_eq!(
            policy.approve_request(&request_id("r2"), &alice(), now(), None),
            Err(PolicyError::NotAnApprover {
                request: request_id("r2"),
                user: alice(),
            })
        );
        policy
            .approve_request(&request_id("r2"), &bob, now(), None)
            .unwrap();
        assert!(
            policy
                .check_domain(&env_id("shared"), &name("example.com"), now())
                .is_allowed()
        );
        policy
            .submit_request(request("r3", "shared", ad_hoc()))
            .unwrap();
        policy
            .deny_request(&request_id("r3"), &carol, now(), Some("no".into()))
            .unwrap();

        // Additional groups lend resources, not approvers: `dev-plus` is still alice's.
        policy
            .submit_request(request("r4", "dev-plus", ad_hoc()))
            .unwrap();
        assert!(matches!(
            policy.approve_request(&request_id("r4"), &bob, now(), None),
            Err(PolicyError::NotAnApprover { .. })
        ));
        policy
            .approve_request(&request_id("r4"), &alice(), now(), None)
            .unwrap();
    }

    #[test]
    fn members_must_be_declared_users_of_declared_groups() {
        let build = |members: BTreeMap<GroupId, BTreeSet<UserId>>| {
            Policy::build(
                vec![suffix_set("cloud", &["amazonaws.com"])],
                BTreeMap::from([
                    (user("alice"), granted(&[])),
                    (group("infra"), granted(&["cloud"])),
                ]),
                Vec::new(),
                BTreeMap::new(),
                members,
                BTreeMap::new(),
            )
        };
        let infra = GroupId::new("infra").unwrap();
        let ghosts = GroupId::new("ghosts").unwrap();
        assert_eq!(
            build(BTreeMap::from([(
                ghosts.clone(),
                BTreeSet::from([alice()])
            )]))
            .unwrap_err(),
            PolicyError::UnknownGroup(ghosts)
        );
        let dave = UserId::new("dave").unwrap();
        assert_eq!(
            build(BTreeMap::from([(
                infra.clone(),
                BTreeSet::from([alice(), dave.clone()])
            )]))
            .unwrap_err(),
            PolicyError::UnknownMember {
                group: infra.clone(),
                user: dave,
            }
        );
        let policy = build(BTreeMap::from([(infra.clone(), BTreeSet::from([alice()]))])).unwrap();
        assert_eq!(policy.members(&infra).collect::<Vec<_>>(), vec![&alice()]);
        assert_eq!(policy.members(&GroupId::new("none").unwrap()).count(), 0);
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
                    selectable: Vec::new(),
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
            ..RequestLimits::default()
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
                    selectable: Vec::new(),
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
                        selectable: Vec::new(),
                    },
                ),
                (
                    group("infra"),
                    Attachment {
                        granted: Vec::new(),
                        requestable: vec![set_id("nodejs")],
                        selectable: Vec::new(),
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
    fn a_set_chosen_for_an_environment_is_its_alone_and_its_owners() {
        let sets = || {
            vec![
                suffix_set("tot", &["tot.example.com"]),
                suffix_set("web", &["web.example.com"]),
                suffix_set("ops", &["ops.example.com"]),
            ]
        };
        let attachments = || {
            BTreeMap::from([
                (
                    user("alice"),
                    Attachment {
                        granted: Vec::new(),
                        requestable: Vec::new(),
                        selectable: vec![set_id("tot"), set_id("web")],
                    },
                ),
                (
                    group("infra"),
                    Attachment {
                        granted: Vec::new(),
                        requestable: Vec::new(),
                        selectable: vec![set_id("ops")],
                    },
                ),
            ])
        };
        let chose = |id: &str, sets: &[&str]| {
            let mut env = environment(id, user("alice"), &["infra"]);
            env.permission_sets = sets.iter().map(|s| set_id(s)).collect();
            env
        };
        let policy = Policy::new(
            sets(),
            attachments(),
            vec![chose("a", &["tot"]), chose("b", &["web"])],
        )
        .unwrap();
        let allowed = |env: &str, host: &str| {
            policy
                .check_domain(&env_id(env), &name(host), now())
                .is_allowed()
        };
        assert!(allowed("a", "tot.example.com"));
        assert!(!allowed("a", "web.example.com"));
        assert!(allowed("b", "web.example.com"));
        assert!(!allowed("b", "tot.example.com"));
        // Bound to the owner, as if the owner held it.
        let a = policy.environment(&env_id("a")).unwrap();
        assert!(
            policy
                .effective_grants(a, now())
                .any(|grant| grant.provenance
                    == Provenance::Static {
                        permission_set: set_id("tot"),
                        principal: user("alice"),
                    })
        );
        let held: Vec<_> = policy
            .held_sets(a, now())
            .into_iter()
            .map(|(set, principal)| (set.id.to_string(), principal))
            .collect();
        assert_eq!(held, [("tot".to_owned(), Some(user("alice")))]);

        // Only from the owner's list: not another set, not an additional group's.
        for chosen in ["ops", "missing"] {
            let error =
                Policy::new(sets(), attachments(), vec![chose("a", &[chosen])]).unwrap_err();
            assert!(
                matches!(&error, PolicyError::NotSelectable { owner, .. } if *owner == user("alice")),
                "{error}"
            );
        }
        // And the list names sets that exist.
        let mut unknown = attachments();
        unknown
            .get_mut(&user("alice"))
            .unwrap()
            .selectable
            .push(set_id("missing"));
        let error = Policy::new(sets(), unknown, Vec::new()).unwrap_err();
        assert!(
            matches!(error, PolicyError::UnknownPermissionSet { .. }),
            "{error}"
        );
    }

    #[test]
    fn a_selectable_set_is_requested_for_as_long_as_the_approver_likes() {
        let mut prod = suffix_set("prod", &["prod.example.com"]);
        prod.max_request_duration = Some(SignedDuration::from_hours(1));
        // A limit of its own, which a choosing owner is not held to.
        let mut tot = suffix_set("tot", &["tot.example.com"]);
        tot.max_request_duration = Some(SignedDuration::from_hours(8));
        let mut policy = Policy::new(
            vec![prod, tot, suffix_set("ops", &["ops.example.com"])],
            BTreeMap::from([
                (
                    user("alice"),
                    Attachment {
                        granted: Vec::new(),
                        requestable: vec![set_id("prod")],
                        selectable: vec![set_id("tot")],
                    },
                ),
                (
                    group("infra"),
                    Attachment {
                        granted: Vec::new(),
                        requestable: Vec::new(),
                        selectable: vec![set_id("ops")],
                    },
                ),
            ]),
            vec![environment("dev", user("alice"), &["infra"])],
        )
        .unwrap();
        let dev = policy.environment(&env_id("dev")).unwrap();
        let requestable: Vec<_> = policy
            .requestable_sets(dev)
            .map(|set| (set.id.to_string(), policy.request_limit(dev, set)))
            .collect();
        assert_eq!(
            requestable,
            [
                ("prod".to_owned(), Some(SignedDuration::from_hours(1))),
                ("tot".to_owned(), None),
            ]
        );
        // An additional group's selectable sets are its own environments' to choose.
        let error = policy
            .submit_request(request(
                "ops",
                "dev",
                vec![RequestedItem::Set(set_id("ops"))],
            ))
            .unwrap_err();
        assert!(
            matches!(error, PolicyError::NotRequestable { .. }),
            "{error}"
        );

        let tot = request("tot", "dev", vec![RequestedItem::Set(set_id("tot"))]);
        assert_eq!(policy.max_approval_duration(&tot), None);
        let both = request(
            "both",
            "dev",
            vec![
                RequestedItem::Set(set_id("tot")),
                RequestedItem::Set(set_id("prod")),
            ],
        );
        assert_eq!(
            policy.max_approval_duration(&both),
            Some(SignedDuration::from_hours(1))
        );
        policy.submit_request(tot).unwrap();
        policy
            .approve_request(&request_id("tot"), &alice(), now(), None)
            .unwrap();
        let allowed = |policy: &Policy| {
            policy
                .check_domain(&env_id("dev"), &name("tot.example.com"), now())
                .is_allowed()
        };
        assert!(allowed(&policy));

        policy
            .submit_request(request(
                "prod",
                "dev",
                vec![RequestedItem::Set(set_id("prod"))],
            ))
            .unwrap();
        policy
            .approve_request(
                &request_id("prod"),
                &alice(),
                now(),
                Some(now() + SignedDuration::from_hours(1)),
            )
            .unwrap();
        assert!(
            policy
                .check_domain(&env_id("dev"), &name("prod.example.com"), now())
                .is_allowed()
        );

        // No longer offered: the approvals grant nothing, for a time or without expiry, nor
        // are the sets held.
        let alices = policy.attachments.get_mut(&user("alice")).unwrap();
        alices.selectable.clear();
        alices.requestable.clear();
        assert!(!allowed(&policy));
        assert!(
            !policy
                .check_domain(&env_id("dev"), &name("prod.example.com"), now())
                .is_allowed()
        );
        let dev = policy.environment(&env_id("dev")).unwrap();
        assert!(policy.held_sets(dev, now()).is_empty());
    }

    #[test]
    fn restored_requests_skip_validation_and_grant_only_what_is_still_offered() {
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

        // Kept as history, granting nothing while nobody offers the set...
        assert!(
            !policy
                .check_domain(&env_id("dev"), &name("s3.amazonaws.com"), now())
                .is_allowed()
        );
        // ...and again once alice does.
        policy
            .attachments
            .get_mut(&user("alice"))
            .unwrap()
            .requestable
            .push(set_id("cloud"));
        assert!(matches!(
            policy.check_domain(&env_id("dev"), &name("s3.amazonaws.com"), now()),
            Decision::Allow(Grant {
                provenance: Provenance::Approved { ref request, .. },
                ..
            }) if *request == request_id("kept")
        ));
        assert_eq!(policy.requests().count(), 2);
        assert_eq!(
            policy
                .requests_of(policy.environment(&env_id("dev")).unwrap())
                .count(),
            1
        );
        assert_eq!(
            policy.restore_request(kept).unwrap_err(),
            PolicyError::DuplicateRequest(request_id("kept"))
        );
    }

    #[test]
    fn a_request_is_the_environment_s_only_under_the_owner_it_was_made_under() {
        let requestable = |sets: &[&str]| Attachment {
            granted: Vec::new(),
            requestable: sets.iter().map(|s| set_id(s)).collect(),
            selectable: Vec::new(),
        };
        // `dev` is `owner`'s; everybody may request `prod`; infra has `members`.
        let build = |owner: Principal, members: &[&str]| {
            Policy::build(
                vec![suffix_set("prod", &["prod.example.net"])],
                BTreeMap::from([
                    (user("alice"), requestable(&["prod"])),
                    (user("bob"), requestable(&["prod"])),
                    (group("infra"), requestable(&["prod"])),
                ]),
                vec![environment("dev", owner, &[])],
                BTreeMap::new(),
                BTreeMap::from([(
                    GroupId::new("infra").unwrap(),
                    members.iter().map(|m| UserId::new(*m).unwrap()).collect(),
                )]),
                BTreeMap::new(),
            )
            .unwrap()
        };
        let bob = UserId::new("bob").unwrap();
        let reaches = |policy: &Policy, domain: &str| {
            policy
                .check_domain(&env_id("dev"), &name(domain), now())
                .is_allowed()
        };

        // alice's `dev` asks for a set and two hosts; she approves the set and one host.
        let mut policy = build(user("alice"), &["alice", "bob"]);
        for (id, item) in [
            ("r-set", RequestedItem::Set(set_id("prod"))),
            ("r-host", RequestedItem::Permission(exact("example.com"))),
            ("r-open", RequestedItem::Permission(exact("example.org"))),
        ] {
            policy
                .submit_request(request(id, "dev", vec![item]))
                .unwrap();
        }
        for id in ["r-set", "r-host"] {
            policy
                .approve_request(&request_id(id), &alice(), now(), None)
                .unwrap();
        }
        assert!(
            policy
                .requests()
                .all(|request| request.owner == Some(user("alice")))
        );
        let recorded: Vec<PermissionRequest> = policy.requests().cloned().collect();
        let restored = |mut policy: Policy| {
            for request in &recorded {
                policy.restore_request(request.clone()).unwrap();
            }
            policy
        };

        // Still alice's, as after a restart of the VM or of ProxyBox: all as it was.
        let same = restored(build(user("alice"), &["alice", "bob"]));
        assert!(reaches(&same, "prod.example.net") && reaches(&same, "example.com"));
        let dev = same.environment(&env_id("dev")).unwrap();
        assert_eq!(same.requests_of(dev).count(), 3);

        // The name is now another owner's environment: bob's, or a group's that alice is
        // even a member of. Either could ask for `prod`, and neither has approved a thing.
        for owner in [user("bob"), group("infra")] {
            let mut other = restored(build(owner.clone(), &["alice", "bob"]));
            assert!(!reaches(&other, "prod.example.net"), "{owner}");
            assert!(!reaches(&other, "example.com"), "{owner}");
            let dev = other.environment(&env_id("dev")).unwrap();
            assert_eq!(other.requests_of(dev).count(), 0, "{owner}");
            assert!(other.held_sets(dev, now()).is_empty(), "{owner}");
            assert!(
                recorded
                    .iter()
                    .all(|request| !other.is_request_of(dev, request)),
                "{owner}"
            );
            // Kept, and nobody's to decide: not the present approvers', not alice's.
            assert_eq!(other.requests().count(), 3, "{owner}");
            for by in [&alice(), &bob] {
                let error = other
                    .approve_request(&request_id("r-open"), by, now(), None)
                    .unwrap_err();
                assert_eq!(
                    error,
                    PolicyError::RequestOfAnotherOwner {
                        request: request_id("r-open"),
                        environment: env_id("dev"),
                        owner: user("alice"),
                    },
                    "{owner}"
                );
                assert_eq!(
                    error.to_string(),
                    "request r-open was made when environment dev was user:alice's; nobody decides it for the environment that has the name now"
                );
                assert!(matches!(
                    other.deny_request(&request_id("r-open"), by, now(), None),
                    Err(PolicyError::RequestOfAnotherOwner { .. })
                ));
                assert!(matches!(
                    other.revoke_request(&request_id("r-set"), by, now()),
                    Err(PolicyError::RequestOfAnotherOwner { .. })
                ));
            }
            // What nobody decided runs out as ever.
            assert_eq!(
                other.expire_overdue_requests(now() + SignedDuration::from_hours(2)),
                vec![request_id("r-open")],
                "{owner}"
            );
        }

        // Back with alice, what she approved holds again.
        let back = restored(build(user("alice"), &[]));
        assert!(reaches(&back, "prod.example.net") && reaches(&back, "example.com"));
    }

    #[test]
    fn an_approval_outlasts_the_membership_of_who_gave_it() {
        // `shared` is infra's. alice approves for it, and then leaves the group.
        let mut policy = policy_with_members(&["alice", "bob"]);
        policy
            .submit_request(request(
                "r1",
                "shared",
                vec![RequestedItem::Permission(exact("example.com"))],
            ))
            .unwrap();
        policy
            .approve_request(&request_id("r1"), &alice(), now(), None)
            .unwrap();
        let approved = policy.request(&request_id("r1")).unwrap().clone();
        assert_eq!(approved.owner, Some(group("infra")));

        let mut later = policy_with_members(&["bob"]);
        later.restore_request(approved).unwrap();
        let reaches = |policy: &Policy| {
            policy
                .check_domain(&env_id("shared"), &name("example.com"), now())
                .is_allowed()
        };
        // The group approved, through her; it still owns the environment.
        assert!(reaches(&later));
        // Who is still there may take it back.
        assert!(matches!(
            later.revoke_request(&request_id("r1"), &alice(), now()),
            Err(PolicyError::NotAnApprover { .. })
        ));
        later
            .revoke_request(&request_id("r1"), &UserId::new("bob").unwrap(), now())
            .unwrap();
        assert!(!reaches(&later));
    }

    #[test]
    fn an_approval_recorded_without_an_owner_holds_while_its_approver_still_approves() {
        let bob = UserId::new("bob").unwrap();
        let example = || vec![RequestedItem::Permission(exact("example.com"))];
        let approved = |id: &str, environment: &str| {
            let mut request = request(id, environment, example());
            request.approve(alice(), now(), None).unwrap();
            assert_eq!(request.owner, None);
            request
        };
        let reaches = |policy: &Policy, environment: &str| {
            policy
                .check_domain(&env_id(environment), &name("example.com"), now())
                .is_allowed()
        };

        // A group's environment: alice approved, and is a member or no longer is.
        for (members, holds) in [(&["alice", "bob"][..], true), (&["bob"][..], false)] {
            let mut policy = policy_with_members(members);
            policy.restore_request(approved("old", "shared")).unwrap();
            assert_eq!(reaches(&policy, "shared"), holds, "{members:?}");
        }

        // A user's environment: still alice's, or the name is bob's now.
        let mut alices = policy();
        alices.restore_request(approved("old", "dev")).unwrap();
        assert!(reaches(&alices, "dev"));
        let mut bobs = Policy::new(
            Vec::new(),
            declared(),
            vec![environment("dev", user("bob"), &[])],
        )
        .unwrap();
        bobs.restore_request(approved("old", "dev")).unwrap();
        assert!(!reaches(&bobs, "dev"));
        // Nothing says whose it was, so it goes by the name: bob sees it and may end it.
        let dev = bobs.environment(&env_id("dev")).unwrap();
        assert_eq!(bobs.requests_of(dev).count(), 1);
        assert!(bobs.held_sets(dev, now()).is_empty());
        // Not in force, it is not given back, and the refusal says why.
        assert_eq!(
            bobs.release_request(&request_id("old"), &env_id("dev"), now()),
            Err(PolicyError::NotInForce {
                request: request_id("old"),
                state: OutOfForce::NotStanding(alice()),
            })
        );
        bobs.revoke_request(&request_id("old"), &bob, now())
            .unwrap();

        // One not decided yet is decided by who approves now, as before.
        let mut policy = policy();
        policy
            .restore_request(request("open", "dev", example()))
            .unwrap();
        policy
            .approve_request(&request_id("open"), &alice(), now(), None)
            .unwrap();
        assert!(reaches(&policy, "dev"));
    }

    #[test]
    fn pinned_gcp_hosts_are_intercepted_whatever_else_allows_them() {
        let google = DomainMatcher::Suffix(name("googleapis.com"));
        let open = PermissionSet::new(set_id("open"), vec![Permission::domain(google.clone())]);
        let pinned = PermissionSet::new(set_id("gcp"), vec![Permission::GcpHost(google)]);
        let mut dev = IsolatedEnvironment::new(EnvironmentId::new("dev").unwrap(), user("alice"));
        dev.addresses.insert("10.0.0.5/32".parse().unwrap());
        let mut other = IsolatedEnvironment::new(EnvironmentId::new("other").unwrap(), user("bob"));
        other.addresses.insert("10.0.0.6/32".parse().unwrap());
        let policy = Policy::new(
            vec![open, pinned],
            BTreeMap::from([
                (
                    user("alice"),
                    Attachment {
                        granted: vec![set_id("open"), set_id("gcp")],
                        requestable: vec![],
                        selectable: Vec::new(),
                    },
                ),
                (
                    user("bob"),
                    Attachment {
                        granted: vec![set_id("open")],
                        requestable: vec![],
                        selectable: Vec::new(),
                    },
                ),
            ]),
            vec![dev.clone(), other.clone()],
        )
        .unwrap();
        let storage = name("storage.googleapis.com");
        // alice: the open grant would tunnel, the pinned one makes it intercepted.
        assert!(matches!(
            policy.access_mode(&dev.id, &storage, now()),
            AccessMode::Intercept(_)
        ));
        assert!(policy.pins_gcp_credentials(&dev.id, &storage, now()));
        // Every method and path of the pinned host passes the request check; the pinning
        // itself is applied by the proxy.
        assert!(
            policy
                .check_request(&dev.id, &storage, "POST", "/upload/storage/v1/b/x/o", now())
                .is_allowed()
        );
        assert!(policy.check_domain(&dev.id, &storage, now()).is_allowed());
        // bob: open only, tunnelled, nothing pinned.
        assert!(matches!(
            policy.access_mode(&other.id, &storage, now()),
            AccessMode::Tunnel(_)
        ));
        assert!(!policy.pins_gcp_credentials(&other.id, &storage, now()));
    }

    #[test]
    fn gcp_roles_are_the_union_of_the_grants() {
        let role = |name: &str| GcpRole::new(name).unwrap();
        let viewer =
            PermissionSet::new(set_id("gcp-viewer"), vec![Permission::Gcp(role("viewer"))]);
        let deploy =
            PermissionSet::new(set_id("gcp-deploy"), vec![Permission::Gcp(role("deploy"))]);
        let mut dev = IsolatedEnvironment::new(EnvironmentId::new("dev").unwrap(), user("alice"));
        dev.addresses.insert("10.0.0.5/32".parse().unwrap());
        let policy = Policy::new(
            vec![viewer, deploy],
            BTreeMap::from([(
                user("alice"),
                Attachment {
                    granted: vec![set_id("gcp-viewer")],
                    requestable: vec![set_id("gcp-deploy")],
                    selectable: Vec::new(),
                },
            )]),
            vec![dev.clone()],
        )
        .unwrap();
        assert_eq!(
            policy.gcp_roles(&dev, now()),
            BTreeSet::from([role("viewer")])
        );
        assert!(
            policy
                .check_gcp_role(&dev.id, &role("viewer"), now())
                .is_allowed()
        );
        assert!(
            !policy
                .check_gcp_role(&dev.id, &role("deploy"), now())
                .is_allowed()
        );
    }

    #[test]
    fn a_cloud_sql_instance_is_held_through_sets_and_asked_for_like_raw_tcp() {
        let main: CloudSqlInstance = "proj:asia-northeast1:main".parse().unwrap();
        let other: CloudSqlInstance = "proj:asia-northeast1:other".parse().unwrap();
        let reader = PermissionSet::new(
            set_id("db-reader"),
            vec![
                Permission::Gcp(GcpRole::new("db-reader").unwrap()),
                Permission::CloudSql(main.clone()),
            ],
        );
        let mut dev = IsolatedEnvironment::new(env_id("dev"), user("alice"));
        dev.addresses.insert("10.0.0.5/32".parse().unwrap());
        let mut policy = Policy::new(
            vec![reader],
            BTreeMap::from([(
                user("alice"),
                Attachment {
                    granted: vec![set_id("db-reader")],
                    requestable: Vec::new(),
                    selectable: Vec::new(),
                },
            )]),
            vec![dev.clone()],
        )
        .unwrap();
        assert!(policy.cloudsql_decision(&dev.id, &main, now()).is_allowed());
        assert!(
            !policy
                .cloudsql_decision(&dev.id, &other, now())
                .is_allowed()
        );
        assert!(
            !policy
                .cloudsql_decision(&env_id("nobody"), &main, now())
                .is_allowed()
        );
        // Another instance is asked for, and approved, as raw TCP to a host would be.
        policy
            .submit_request(request(
                "r1",
                "dev",
                vec![RequestedItem::Permission(Permission::CloudSql(
                    other.clone(),
                ))],
            ))
            .unwrap();
        policy
            .approve_request(&request_id("r1"), &alice(), now(), None)
            .unwrap();
        assert!(
            policy
                .cloudsql_decision(&dev.id, &other, now())
                .is_allowed()
        );
    }

    #[test]
    fn an_address_is_reached_by_a_grant_for_it_alone_held_or_asked_for() {
        let tcp = |host: &str, ports: &str| {
            Permission::Tcp(crate::TcpAccess::from_parts(host, &[ports.to_owned()]).unwrap())
        };
        let (held, asked) = (Ipv4Addr::new(192, 0, 2, 10), Ipv4Addr::new(192, 0, 2, 20));
        let sets = vec![
            PermissionSet::new(set_id("ctf"), vec![tcp("192.0.2.10", "1337")]),
            // Every name there is, on every port: no address.
            PermissionSet::new(set_id("names"), vec![tcp("regex:.*", "1-65535")]),
        ];
        let mut dev = IsolatedEnvironment::new(env_id("dev"), user("alice"));
        dev.addresses.insert("10.0.0.5/32".parse().unwrap());
        let mut policy = Policy::new(
            sets,
            BTreeMap::from([(
                user("alice"),
                Attachment {
                    granted: vec![set_id("ctf"), set_id("names")],
                    requestable: Vec::new(),
                    selectable: Vec::new(),
                },
            )]),
            vec![dev.clone()],
        )
        .unwrap();
        let allowed = |policy: &Policy, address, port, at| {
            policy
                .tcp_address_decision(&dev.id, address, port, at)
                .is_allowed()
        };
        assert!(allowed(&policy, held, 1337, now()));
        assert!(!allowed(&policy, held, 1338, now()));
        assert!(!allowed(&policy, asked, 1337, now()));
        assert!(
            !policy
                .tcp_address_decision(&env_id("nobody"), held, 1337, now())
                .is_allowed()
        );
        // Another is asked for, by itself, and is in force for as long as was approved.
        policy
            .submit_request(request(
                "r1",
                "dev",
                vec![RequestedItem::Permission(tcp("192.0.2.20", "31337"))],
            ))
            .unwrap();
        assert!(!allowed(&policy, asked, 31337, now()));
        let end = now() + SignedDuration::from_mins(30);
        policy
            .approve_request(&request_id("r1"), &alice(), now(), Some(end))
            .unwrap();
        assert!(allowed(&policy, asked, 31337, now()));
        assert!(!allowed(&policy, asked, 1337, now()));
        assert!(!allowed(&policy, asked, 31337, end));
    }

    /// An address on a private network is granted by the definitions alone: by a set held,
    /// or by one asked for and approved, as the set says it. The address asked for by
    /// itself grants nothing, approved or not: the environment's request and its owner's
    /// approval do not open a private network, which the administrator's definitions
    /// alone do.
    #[test]
    fn an_address_on_a_private_network_is_granted_by_the_definitions_alone() {
        let tcp = |host: &str| {
            Permission::Tcp(crate::TcpAccess::from_parts(host, &["8888".to_owned()]).unwrap())
        };
        let (held, offered, asked) = (
            Ipv4Addr::new(192, 168, 10, 5),
            Ipv4Addr::new(10, 1, 2, 3),
            Ipv4Addr::new(172, 16, 0, 9),
        );
        let sets = vec![
            PermissionSet::new(set_id("tool"), vec![tcp("192.168.10.5")]),
            PermissionSet::new(set_id("lab"), vec![tcp("10.1.2.3")]),
        ];
        let mut dev = IsolatedEnvironment::new(env_id("dev"), user("alice"));
        dev.addresses.insert("10.0.0.5/32".parse().unwrap());
        let mut policy = Policy::new(
            sets,
            BTreeMap::from([(
                user("alice"),
                Attachment {
                    granted: vec![set_id("tool")],
                    requestable: vec![set_id("lab")],
                    selectable: Vec::new(),
                },
            )]),
            vec![dev.clone()],
        )
        .unwrap();
        let allowed = |policy: &Policy, address| {
            policy
                .tcp_address_decision(&dev.id, address, 8888, now())
                .is_allowed()
        };
        assert!(allowed(&policy, held));
        assert!(!allowed(&policy, offered));
        assert!(!allowed(&policy, asked));

        // The set that names it, asked for and approved.
        policy
            .submit_request(request(
                "r1",
                "dev",
                vec![RequestedItem::Set(set_id("lab"))],
            ))
            .unwrap();
        policy
            .approve_request(&request_id("r1"), &alice(), now(), None)
            .unwrap();
        assert!(allowed(&policy, offered));

        // The address by itself, as an older ProxyBox took it in a request.
        policy
            .submit_request(request(
                "r2",
                "dev",
                vec![RequestedItem::Permission(tcp("172.16.0.9"))],
            ))
            .unwrap();
        policy
            .approve_request(&request_id("r2"), &alice(), now(), None)
            .unwrap();
        assert!(!allowed(&policy, asked));
        // Where connections are to be led: what the sets name, held or offered, with their
        // ports; not the address asked for by itself, nor public ones.
        let listed: Vec<(Ipv4Addr, String)> = policy
            .private_tcp_addresses(&dev, now())
            .into_iter()
            .map(|(address, ports)| (address, ports.to_string()))
            .collect();
        assert_eq!(
            listed,
            [(offered, "8888".to_owned()), (held, "8888".to_owned())]
        );
    }

    #[test]
    fn the_private_addresses_listed_are_those_of_the_sets_with_their_ports_merged() {
        let tcp = |host: &str, ports: &[&str]| {
            Permission::Tcp(
                crate::TcpAccess::from_parts(
                    host,
                    &ports.iter().map(|p| (*p).to_owned()).collect::<Vec<_>>(),
                )
                .unwrap(),
            )
        };
        let sets = vec![
            PermissionSet::new(
                set_id("tool"),
                vec![
                    tcp("192.168.10.5", &["8888"]),
                    tcp("93.184.216.34", &["1337"]),
                    tcp("db.example.net", &["5432"]),
                ],
            ),
            PermissionSet::new(set_id("more"), vec![tcp("192.168.10.5", &["22", "8889"])]),
            PermissionSet::new(set_id("bobs"), vec![tcp("10.9.9.9", &["22"])]),
        ];
        let mut dev = IsolatedEnvironment::new(env_id("dev"), user("alice"));
        dev.addresses.insert("10.0.0.5/32".parse().unwrap());
        let policy = Policy::new(
            sets,
            BTreeMap::from([
                (
                    user("alice"),
                    Attachment {
                        granted: vec![set_id("tool")],
                        requestable: vec![set_id("more")],
                        selectable: Vec::new(),
                    },
                ),
                (
                    user("bob"),
                    Attachment {
                        granted: vec![set_id("bobs")],
                        requestable: Vec::new(),
                        selectable: Vec::new(),
                    },
                ),
            ]),
            vec![dev.clone()],
        )
        .unwrap();
        let listed: Vec<(Ipv4Addr, String)> = policy
            .private_tcp_addresses(&dev, now())
            .into_iter()
            .map(|(address, ports)| (address, ports.to_string()))
            .collect();
        assert_eq!(
            listed,
            [(Ipv4Addr::new(192, 168, 10, 5), "22,8888-8889".to_owned())]
        );
    }

    /// `dev`, alice's: the set `staging` held, and `prod-db` (which gives `staging` too) and
    /// `prod-web` to be asked for.
    fn with_warpgate_roles() -> (Policy, IsolatedEnvironment) {
        let gives = |id: &str, roles: &[&str]| {
            PermissionSet::new(
                set_id(id),
                roles
                    .iter()
                    .map(|name| Permission::Warpgate(WarpgateRole::new(*name).unwrap()))
                    .collect(),
            )
        };
        let mut dev = IsolatedEnvironment::new(env_id("dev"), user("alice"));
        dev.addresses.insert("10.0.0.5/32".parse().unwrap());
        let policy = Policy::new(
            vec![
                gives("staging", &["staging"]),
                gives("prod-db", &["prod-db", "staging"]),
                gives("prod-web", &["prod-web"]),
            ],
            BTreeMap::from([(
                user("alice"),
                Attachment {
                    granted: vec![set_id("staging")],
                    requestable: vec![set_id("prod-db"), set_id("prod-web")],
                    selectable: Vec::new(),
                },
            )]),
            vec![dev.clone()],
        )
        .unwrap();
        (policy, dev)
    }

    #[test]
    fn a_warpgate_role_is_held_until_the_last_grant_that_gives_it_ends() {
        let role = |name: &str| WarpgateRole::new(name).unwrap();
        let (mut policy, dev) = with_warpgate_roles();
        let approve = |policy: &mut Policy, id: &str, set: &str, until: Option<Timestamp>| {
            policy
                .submit_request(request(id, "dev", vec![RequestedItem::Set(set_id(set))]))
                .unwrap();
            policy
                .approve_request(&request_id(id), &alice(), now(), until)
                .unwrap();
        };

        // What a set held gives is held without an end.
        assert_eq!(
            policy.warpgate_roles(&dev, now()),
            BTreeMap::from([(role("staging"), None)])
        );

        // An approval for a time gives its roles until then. `staging` comes both ways, and
        // what has no end outlasts what has one.
        let one = at("2026-11-05T13:00:00Z");
        approve(&mut policy, "r1", "prod-db", Some(one));
        assert_eq!(
            policy.warpgate_roles(&dev, now()),
            BTreeMap::from([(role("prod-db"), Some(one)), (role("staging"), None)])
        );

        // Two approvals that give one role: it is held until the later of them ends.
        let two = at("2026-11-05T14:00:00Z");
        approve(&mut policy, "r2", "prod-db", Some(two));
        assert_eq!(
            policy.warpgate_roles(&dev, now())[&role("prod-db")],
            Some(two)
        );
        assert_eq!(
            policy.warpgate_roles(&dev, one)[&role("prod-db")],
            Some(two)
        );
        // And an approval that does not run out gives its role without an end.
        approve(&mut policy, "r3", "prod-web", None);
        assert_eq!(policy.warpgate_roles(&dev, now())[&role("prod-web")], None);

        // When the last grant that gave a role has ended, the role is no longer held.
        assert_eq!(
            policy.warpgate_roles(&dev, two),
            BTreeMap::from([(role("prod-web"), None), (role("staging"), None)])
        );
        // Taken back, an approval gives nothing from then on, whatever its end was.
        policy
            .revoke_request(&request_id("r3"), &alice(), now())
            .unwrap();
        assert_eq!(
            policy
                .warpgate_roles(&dev, now())
                .keys()
                .collect::<Vec<_>>(),
            [&role("prod-db"), &role("staging")]
        );

        // A role opens no way to any host by itself: where the bastion is, no set says,
        // and this policy has not been told.
        let bastion = name("warpgate.example.com");
        assert!(!policy.check_domain(&dev.id, &bastion, now()).is_allowed());
        assert_eq!(
            Permission::Warpgate(role("DB Admins")).to_string(),
            "warpgate role \"DB Admins\""
        );
    }

    #[test]
    fn a_role_opens_the_way_to_the_bastion_where_the_policy_was_told_it_is() {
        let role = |name: &str| Permission::Warpgate(WarpgateRole::new(name).unwrap());
        let bastion = name("warpgate.example.com");
        // alice's `dev` holds a role by a set. bob's `web` holds none: it reaches the host
        // of the bastion over HTTP(S), and a database over raw TCP. carol's `idle` holds
        // nothing, and may ask for a set that gives a role.
        let environment = |id: &str, owner: &str| IsolatedEnvironment::new(env_id(id), user(owner));
        let database =
            crate::TcpAccess::from_parts("db.example.net", &["5432".to_owned()]).unwrap();
        let mut policy = Policy::new(
            vec![
                PermissionSet::new(set_id("staging"), vec![role("staging")]),
                PermissionSet::new(set_id("prod-db"), vec![role("prod-db")]),
                PermissionSet::new(set_id("console"), vec![exact("warpgate.example.com")]),
                PermissionSet::new(set_id("db"), vec![Permission::Tcp(database)]),
            ],
            BTreeMap::from([
                (user("alice"), granted(&["staging"])),
                (user("bob"), granted(&["console", "db"])),
                (
                    user("carol"),
                    Attachment {
                        requestable: vec![set_id("prod-db")],
                        ..Attachment::default()
                    },
                ),
            ]),
            vec![
                environment("dev", "alice"),
                environment("web", "bob"),
                environment("idle", "carol"),
            ],
        )
        .unwrap();
        // What the policy lets an environment do with a host: look its name up, have the
        // name answered as one reached over raw TCP, and connect to the port.
        let ways = |policy: &Policy, environment: &str, host: &DomainName, port: u16, at| {
            let id = env_id(environment);
            (
                policy.check_domain(&id, host, at).is_allowed(),
                policy.tcp_covers(&id, host, at),
                policy.tcp_decision(&id, host, port, at).is_allowed(),
            )
        };
        let (open, shut) = ((true, true, true), (false, false, false));

        // Not told where the bastion is, a role opens no way anywhere.
        assert_eq!(policy.bastion(), None);
        assert_eq!(ways(&policy, "dev", &bastion, 2222, now()), shut);

        policy.set_bastion(Some(BastionAddress::new(bastion.clone(), 2222)));
        assert_eq!(policy.bastion().map(BastionAddress::port), Some(2222));
        // Told, the environment that holds a role has all of it, and the grant that says
        // so is the one that gives the role.
        assert_eq!(ways(&policy, "dev", &bastion, 2222, now()), open);
        for decision in [
            policy.check_domain(&env_id("dev"), &bastion, now()),
            policy.tcp_decision(&env_id("dev"), &bastion, 2222, now()),
        ] {
            let Decision::Allow(grant) = decision else {
                panic!("{decision:?}");
            };
            assert_eq!(grant.permission, role("staging"));
            assert!(matches!(
                grant.provenance,
                Provenance::Static { ref permission_set, .. } if *permission_set == set_id("staging")
            ));
        }
        // The port the bastion takes logins on and no other; and the bastion, not what
        // is called alike or is another host's same port.
        for port in [22, 443, 2223] {
            assert_eq!(
                ways(&policy, "dev", &bastion, port, now()),
                (true, true, false),
                "{port}"
            );
        }
        for other in [
            "example.com",
            "db.warpgate.example.com",
            "warpgate.example.org",
        ] {
            assert_eq!(
                ways(&policy, "dev", &name(other), 2222, now()),
                shut,
                "{other}"
            );
        }
        // Nothing of it goes over HTTP(S): that takes a permission that names the host.
        assert_eq!(
            policy.access_mode(&env_id("dev"), &bastion, now()),
            AccessMode::Deny(DenyReason::NoMatchingGrant)
        );

        // An environment that holds no role has no way there. One that reaches the host
        // over HTTP(S) has that, and not the port the bastion takes logins on.
        assert_eq!(ways(&policy, "idle", &bastion, 2222, now()), shut);
        assert_eq!(
            ways(&policy, "web", &bastion, 2222, now()),
            (true, false, false)
        );
        assert!(matches!(
            policy.access_mode(&env_id("web"), &bastion, now()),
            AccessMode::Tunnel(_)
        ));

        // A role held on an approval opens the way until the approval ends, or is taken
        // back.
        let until = at("2026-11-05T13:00:00Z");
        policy
            .submit_request(request(
                "r1",
                "idle",
                vec![RequestedItem::Set(set_id("prod-db"))],
            ))
            .unwrap();
        let carol = UserId::new("carol").unwrap();
        policy
            .approve_request(&request_id("r1"), &carol, now(), Some(until))
            .unwrap();
        assert_eq!(ways(&policy, "idle", &bastion, 2222, now()), open);
        assert_eq!(ways(&policy, "idle", &bastion, 2222, until), shut);
        policy
            .revoke_request(&request_id("r1"), &carol, now())
            .unwrap();
        assert_eq!(ways(&policy, "idle", &bastion, 2222, now()), shut);

        // What a permission reaches here is asked of the policy: a role says nothing of
        // it by itself, and any other permission says the same either way.
        let staging = role("staging");
        assert!(!staging.covers_domain(&bastion) && !staging.allows_tcp(&bastion, 2222));
        assert!(policy.covers_domain(&staging, &bastion));
        assert!(policy.covers_tcp_host(&staging, &bastion));
        assert!(policy.allows_tcp(&staging, &bastion, 2222));
        assert!(!policy.allows_tcp(&staging, &bastion, 22));
        let console = exact("warpgate.example.com");
        assert!(policy.covers_domain(&console, &bastion));
        assert!(!policy.covers_tcp_host(&console, &bastion));
        assert!(!policy.allows_tcp(&console, &bastion, 2222));
        // A permission for raw TCP reaches what it names, with a bastion told or without,
        // and the environment that holds it has that way as before.
        let database = name("db.example.net");
        let tcp = Permission::Tcp(
            crate::TcpAccess::from_parts("db.example.net", &["5432".to_owned()]).unwrap(),
        );
        assert!(policy.covers_domain(&tcp, &database));
        assert!(policy.covers_tcp_host(&tcp, &database));
        assert!(policy.allows_tcp(&tcp, &database, 5432));
        assert!(!policy.allows_tcp(&tcp, &database, 2222));
        assert!(!policy.covers_tcp_host(&tcp, &bastion));
        assert_eq!(ways(&policy, "web", &database, 5432, now()), open);
        assert_eq!(
            ways(&policy, "web", &database, 2222, now()),
            (true, true, false)
        );
        assert_eq!(ways(&policy, "dev", &database, 5432, now()), shut);

        // Told that there is no bastion any more, a role opens no way again.
        policy.set_bastion(None);
        assert_eq!(ways(&policy, "dev", &bastion, 2222, now()), shut);
    }

    #[test]
    fn a_warpgate_role_is_not_asked_for_by_itself() {
        let role = WarpgateRole::new("prod-db").unwrap();
        let (mut policy, dev) = with_warpgate_roles();
        // alice approves for `dev`, and would be the one to approve this for herself.
        let error = policy
            .submit_request(request(
                "r1",
                "dev",
                vec![RequestedItem::Permission(Permission::Warpgate(
                    role.clone(),
                ))],
            ))
            .unwrap_err();
        assert_eq!(
            error,
            PolicyError::WarpgateRoleNotRequestable(request_id("r1"))
        );
        assert!(policy.request(&request_id("r1")).is_none());
        assert!(!policy.warpgate_roles(&dev, now()).contains_key(&role));
    }

    #[test]
    fn an_egress_is_held_through_a_set_always_or_once_approved_and_never_asked_for_alone() {
        let egress = |name: &str| EgressName::new(name).unwrap();
        let gives = |id: &str, name: &str| {
            PermissionSet::new(set_id(id), vec![Permission::Egress(egress(name))])
        };
        let mut dev = IsolatedEnvironment::new(env_id("dev"), user("alice"));
        dev.addresses.insert("10.0.0.5/32".parse().unwrap());
        let mut policy = Policy::new(
            vec![gives("egress-jp", "jp"), gives("egress-vultr", "vultr-sgp")],
            BTreeMap::from([(
                user("alice"),
                Attachment {
                    granted: vec![set_id("egress-jp")],
                    requestable: vec![set_id("egress-vultr")],
                    selectable: Vec::new(),
                },
            )]),
            vec![dev.clone()],
        )
        .unwrap();
        assert_eq!(policy.egresses(&dev, now()), BTreeSet::from([egress("jp")]));
        assert!(
            policy
                .check_egress(&dev.id, &egress("jp"), now())
                .is_allowed()
        );
        assert!(
            !policy
                .check_egress(&dev.id, &egress("vultr-sgp"), now())
                .is_allowed()
        );
        assert_eq!(
            policy.check_egress(&env_id("nowhere"), &egress("jp"), now()),
            Decision::Deny(DenyReason::UnknownEnvironment)
        );

        // Not by itself: it comes with its set.
        let error = policy
            .submit_request(request(
                "r1",
                "dev",
                vec![RequestedItem::Permission(Permission::Egress(egress(
                    "vultr-sgp",
                )))],
            ))
            .unwrap_err();
        assert_eq!(error, PolicyError::EgressNotRequestable(request_id("r1")));

        // The set asked for and approved for an hour: held until then.
        let until = now() + jiff::SignedDuration::from_hours(1);
        policy
            .submit_request(request(
                "r2",
                "dev",
                vec![RequestedItem::Set(set_id("egress-vultr"))],
            ))
            .unwrap();
        policy
            .approve_request(&request_id("r2"), &alice(), now(), Some(until))
            .unwrap();
        assert!(
            policy
                .check_egress(&dev.id, &egress("vultr-sgp"), now())
                .is_allowed()
        );
        assert_eq!(
            policy.egresses(&dev, until + jiff::SignedDuration::from_secs(1)),
            BTreeSet::from([egress("jp")])
        );
    }

    #[test]
    fn a_token_says_what_the_sets_held_add_up_to() {
        use crate::{ClaimValue, JwtAccess};
        let audience = |value: &str| JwtAudience::new(value).unwrap();
        let text = |value: &str| ClaimValue::Text(value.to_owned());
        let list =
            |values: &[&str]| ClaimValue::List(values.iter().map(|v| (*v).to_owned()).collect());
        let jwt = |id: &str, aud: &str, claims: &[(&str, ClaimValue)], inject: Vec<Injection>| {
            let claims = claims
                .iter()
                .map(|(name, value)| ((*name).to_owned(), value.clone()))
                .collect();
            PermissionSet::new(
                set_id(id),
                vec![Permission::Jwt(
                    JwtAccess::new(audience(aud), claims, inject).unwrap(),
                )],
            )
        };
        let to_notes = Injection::from_parts(
            "notes.internal.example",
            "Authorization",
            Some("Bearer {value}"),
        )
        .unwrap();
        let mut policy = Policy::new(
            vec![
                jwt(
                    "notes-read",
                    "notes",
                    &[("team", text("docs")), ("roles", list(&["reader"]))],
                    vec![to_notes.clone()],
                ),
                jwt(
                    "notes-write",
                    "notes",
                    &[("roles", list(&["writer"]))],
                    vec![],
                ),
                jwt(
                    "notes-other-team",
                    "notes",
                    &[("team", text("ops"))],
                    vec![],
                ),
                jwt("wiki", "wiki", &[], vec![]),
            ],
            BTreeMap::from([
                (
                    user("alice"),
                    Attachment {
                        granted: vec![set_id("notes-read")],
                        requestable: vec![set_id("notes-write"), set_id("notes-other-team")],
                        selectable: Vec::new(),
                    },
                ),
                (user("bob"), granted(&[])),
                (group("docs"), granted(&[])),
            ]),
            vec![
                environment("dev", user("alice"), &["docs"]),
                environment("other", user("bob"), &[]),
            ],
        )
        .unwrap();
        let dev = policy.environment(&env_id("dev")).unwrap().clone();

        assert_eq!(
            policy.jwt_audiences(&dev, now()),
            BTreeSet::from([audience("notes")])
        );
        let identity = policy
            .jwt_identity(&dev.id, &audience("notes"), now())
            .unwrap();
        assert_eq!(identity.environment, env_id("dev"));
        assert_eq!(identity.owner, user("alice"));
        assert_eq!(
            identity.groups,
            BTreeSet::from([GroupId::new("docs").unwrap()])
        );
        assert_eq!(identity.claims["team"], text("docs"));
        assert_eq!(identity.claims["roles"], list(&["reader"]));
        assert_eq!(identity.sets, BTreeSet::from([set_id("notes-read")]));
        assert_eq!(identity.expires_at, None);
        // An audience not held, and an environment that holds nothing.
        assert_eq!(
            policy.jwt_identity(&dev.id, &audience("wiki"), now()),
            Err(JwtDenied::NotHeld)
        );
        assert_eq!(
            policy.jwt_identity(&env_id("other"), &audience("notes"), now()),
            Err(JwtDenied::NotHeld)
        );
        assert_eq!(
            policy.jwt_identity(&env_id("ghost"), &audience("notes"), now()),
            Err(JwtDenied::UnknownEnvironment)
        );
        // The token goes into requests to the host the grant names, and nowhere else; a host
        // with a token to inject is looked into.
        let injected = policy.jwt_injections(&dev.id, &name("notes.internal.example"), now());
        assert_eq!(injected.len(), 1);
        assert_eq!(injected[0].audience, audience("notes"));
        assert_eq!(injected[0].injection, to_notes);
        assert!(
            policy
                .jwt_injections(&dev.id, &name("example.com"), now())
                .is_empty()
        );

        // A set approved for a while adds its roles, and the token ends with the approval.
        policy
            .submit_request(request(
                "r1",
                "dev",
                vec![RequestedItem::Set(set_id("notes-write"))],
            ))
            .unwrap();
        let until = at("2026-11-05T12:05:00Z");
        policy
            .approve_request(&request_id("r1"), &alice(), now(), Some(until))
            .unwrap();
        let identity = policy
            .jwt_identity(&dev.id, &audience("notes"), now())
            .unwrap();
        assert_eq!(identity.claims["roles"], list(&["reader", "writer"]));
        assert_eq!(
            identity.sets,
            BTreeSet::from([set_id("notes-read"), set_id("notes-write")])
        );
        assert_eq!(identity.expires_at, Some(until));
        let later = policy
            .jwt_identity(&dev.id, &audience("notes"), until)
            .unwrap();
        assert_eq!(later.claims["roles"], list(&["reader"]));
        assert_eq!(later.expires_at, None);

        // Two sets that say different things in one claim: no token, rather than a guess.
        policy
            .submit_request(request(
                "r2",
                "dev",
                vec![RequestedItem::Set(set_id("notes-other-team"))],
            ))
            .unwrap();
        policy
            .approve_request(&request_id("r2"), &alice(), now(), None)
            .unwrap();
        assert_eq!(
            policy.jwt_identity(&dev.id, &audience("notes"), now()),
            Err(JwtDenied::Conflict {
                claim: "team".to_owned()
            })
        );

        // An audience asked for on its own says who the environment is, and names no set.
        policy
            .submit_request(request(
                "r3",
                "dev",
                vec![RequestedItem::Permission(Permission::Jwt(
                    JwtAccess::plain(audience("wiki")),
                ))],
            ))
            .unwrap();
        policy
            .approve_request(&request_id("r3"), &alice(), now(), None)
            .unwrap();
        let identity = policy
            .jwt_identity(&dev.id, &audience("wiki"), now())
            .unwrap();
        assert!(identity.claims.is_empty());
        assert!(identity.sets.is_empty());
    }

    #[test]
    fn a_host_a_token_goes_to_is_looked_into() {
        use crate::JwtAccess;
        let to_notes = Injection::from_parts(
            "notes.internal.example",
            "Authorization",
            Some("Bearer {value}"),
        )
        .unwrap();
        let policy = Policy::new(
            vec![PermissionSet::new(
                set_id("notes"),
                vec![
                    exact("notes.internal.example"),
                    Permission::Jwt(
                        JwtAccess::new(
                            JwtAudience::new("notes").unwrap(),
                            Claims::new(),
                            vec![to_notes],
                        )
                        .unwrap(),
                    ),
                ],
            )],
            BTreeMap::from([(user("alice"), granted(&["notes"]))]),
            vec![environment("dev", user("alice"), &[])],
        )
        .unwrap();
        assert!(matches!(
            policy.access_mode(&env_id("dev"), &name("notes.internal.example"), now()),
            AccessMode::Intercept(_)
        ));
        // The token grants no reach of its own.
        assert!(
            !policy
                .check_domain(&env_id("dev"), &name("other.internal.example"), now())
                .is_allowed()
        );
    }

    #[test]
    fn mcp_tools_are_allowed_by_any_covering_grant() {
        use crate::McpAccess;
        let mcp = |id: &str, server: &str, tools: Option<&[&str]>| {
            let tools = tools.map(|t| t.iter().map(|s| s.to_string()).collect::<Vec<_>>());
            PermissionSet::new(
                set_id(id),
                vec![Permission::Mcp(
                    McpAccess::from_parts(server, tools.as_deref()).unwrap(),
                )],
            )
        };
        let policy = Policy::new(
            vec![
                mcp("docs", "context7", Some(&["get-library-docs"])),
                mcp("docs-more", "context7", Some(&["resolve-library-id"])),
                mcp("all-of-it", "github", None),
            ],
            BTreeMap::from([
                (user("alice"), granted(&["docs", "docs-more"])),
                (group("infra"), granted(&["all-of-it"])),
            ]),
            vec![
                environment("dev", user("alice"), &[]),
                environment("dev-plus", user("alice"), &["infra"]),
            ],
        )
        .unwrap();
        let context7 = McpServerId::new("context7").unwrap();
        let github = McpServerId::new("github").unwrap();
        let dev = env_id("dev");
        assert!(
            policy
                .check_tool(&dev, &context7, "get-library-docs", now())
                .is_allowed()
        );
        assert!(
            policy
                .check_tool(&dev, &context7, "resolve-library-id", now())
                .is_allowed()
        );
        assert_eq!(
            policy.check_tool(&dev, &context7, "other", now()),
            Decision::Deny(DenyReason::NoMatchingGrant)
        );
        assert_eq!(
            policy.check_tool(&dev, &github, "anything", now()),
            Decision::Deny(DenyReason::NoMatchingGrant)
        );
        assert!(
            policy
                .check_tool(&env_id("dev-plus"), &github, "anything", now())
                .is_allowed()
        );
        assert_eq!(
            policy.check_tool(&env_id("nope"), &context7, "x", now()),
            Decision::Deny(DenyReason::UnknownEnvironment)
        );

        let servers = policy.mcp_servers(policy.environment(&dev).unwrap(), now());
        assert_eq!(servers.len(), 1);
        assert_eq!(
            servers[&context7].names(),
            Some(vec![
                "get-library-docs".to_owned(),
                "resolve-library-id".to_owned()
            ])
        );
        let servers = policy.mcp_servers(policy.environment(&env_id("dev-plus")).unwrap(), now());
        assert_eq!(servers[&github], Tools::Any);
        assert!(!Permission::Mcp(McpAccess::any(github)).covers_domain(&name("github.com")));
    }

    #[test]
    fn injected_secrets_force_interception_and_are_listed() {
        let inject = |domain: &str| {
            Injection::from_parts(domain, "Authorization", Some("Bearer {value}")).unwrap()
        };
        let mut github = suffix_set("github", &["github.com"]);
        github.secrets.push(crate::SecretParameter {
            name: SecretName::new("github-token").unwrap(),
            scope: Scope::new(),
            inject: vec![inject("api.github.com")],
            ssh: Vec::new(),
        });
        let mut cloud = secret_set("cloud", "aws-key");
        cloud.secrets[0].inject.push(inject("aws.example.com"));
        let policy = Policy::with_secrets(
            vec![github, cloud],
            BTreeMap::from([
                (user("alice"), granted(&["github"])),
                (group("infra"), granted(&["cloud"])),
            ]),
            vec![environment("dev", user("alice"), &["infra"])],
            declare(&[
                ("user:alice", &["github-token"]),
                ("group:infra", &["aws-key"]),
            ]),
        )
        .unwrap();
        let dev = env_id("dev");

        // The host is allowed whole, but a secret goes into its requests: look inside.
        assert!(matches!(
            policy.access_mode(&dev, &name("api.github.com"), now()),
            AccessMode::Intercept(_)
        ));
        assert!(matches!(
            policy.access_mode(&dev, &name("github.com"), now()),
            AccessMode::Tunnel(_)
        ));
        // An injection never widens access: no grant covers this host.
        assert_eq!(
            policy.access_mode(&dev, &name("aws.example.com"), now()),
            AccessMode::Deny(DenyReason::NoMatchingGrant)
        );

        let injected = policy.injections(&dev, &name("api.github.com"), now());
        assert_eq!(injected.len(), 1);
        assert_eq!(injected[0].secret, secret("user:alice/github-token"));
        assert_eq!(injected[0].injection.header(), "Authorization");
        assert!(matches!(
            injected[0].provenance,
            Provenance::Static { ref permission_set, .. } if permission_set.as_str() == "github"
        ));
        assert!(
            policy
                .injections(&dev, &name("github.com"), now())
                .is_empty()
        );
        assert!(
            policy
                .injections(&env_id("nope"), &name("api.github.com"), now())
                .is_empty()
        );
    }

    /// A set asking for the secret `name`, with no network permissions.
    fn secret_set(id: &str, name: &str) -> PermissionSet {
        let mut set = PermissionSet::new(set_id(id), Vec::new());
        set.secrets
            .push(crate::SecretParameter::new(SecretName::new(name).unwrap()));
        set
    }

    fn declare(entries: &[(&str, &[&str])]) -> BTreeMap<Principal, BTreeSet<SecretName>> {
        entries
            .iter()
            .map(|(principal, names)| {
                (
                    principal.parse().unwrap(),
                    names.iter().map(|n| SecretName::new(*n).unwrap()).collect(),
                )
            })
            .collect()
    }

    fn secret(text: &str) -> SecretRef {
        text.parse().unwrap()
    }

    /// alice (secret `aws-key`) owns `dev`, which also uses groups `infra` and `data`; both
    /// groups declare `aws-key` and `db-password` and grant them through `cloud`/`db`.
    fn secret_policy(alice_sets: &[&str]) -> Policy {
        Policy::with_secrets(
            vec![
                secret_set("mine", "aws-key"),
                secret_set("cloud", "aws-key"),
                secret_set("db", "db-password"),
            ],
            BTreeMap::from([
                (user("alice"), granted(alice_sets)),
                (group("infra"), granted(&["cloud", "db"])),
                (group("data"), granted(&["cloud", "db"])),
            ]),
            vec![environment("dev", user("alice"), &["infra", "data"])],
            declare(&[
                ("user:alice", &["aws-key"]),
                ("group:infra", &["aws-key", "db-password"]),
                ("group:data", &["aws-key", "db-password"]),
            ]),
        )
        .unwrap()
    }

    #[test]
    fn sets_may_ask_principals_for_secrets_not_declared_yet() {
        // An owner stores a secret after the set that names it is theirs: not an error.
        let early = Policy::with_secrets(
            vec![secret_set("github", "github-token")],
            BTreeMap::from([(user("alice"), granted(&["github"]))]),
            vec![environment("dev", user("alice"), &[])],
            BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(early.declared_secrets(&user("alice")).count(), 0);

        let policy = Policy::with_secrets(
            vec![secret_set("github", "github-token")],
            BTreeMap::from([(user("alice"), granted(&["github"]))]),
            vec![environment("dev", user("alice"), &[])],
            declare(&[("user:alice", &["github-token"])]),
        )
        .unwrap();
        let grants: Vec<_> = policy
            .secret_grants(policy.environment(&env_id("dev")).unwrap(), now())
            .collect();
        assert_eq!(grants.len(), 1);
        assert_eq!(
            grants[0].permission.to_string(),
            "secret user:alice/github-token"
        );
        assert_eq!(
            policy.declared_secrets(&user("alice")).collect::<Vec<_>>(),
            vec![&SecretName::new("github-token").unwrap()]
        );
    }

    #[test]
    fn bare_names_resolve_to_the_owner_then_the_only_candidate() {
        let aws = SecretName::new("aws-key").unwrap();
        let db = SecretName::new("db-password").unwrap();
        let unknown = SecretName::new("unknown").unwrap();

        // alice grants her own aws-key: hers wins over the groups'.
        let policy = secret_policy(&["mine"]);
        let dev = policy.environment(&env_id("dev")).unwrap();
        assert_eq!(
            policy.secret_grants(dev, now()).count(),
            5,
            "alice's plus two per group"
        );
        assert_eq!(
            policy.resolve_secret(dev, &aws, now()),
            Ok(secret("user:alice/aws-key"))
        );
        // Two groups grant db-password and alice does not: ambiguous.
        assert_eq!(
            policy.resolve_secret(dev, &db, now()),
            Err(SecretLookupError::Ambiguous {
                name: db.clone(),
                candidates: vec![
                    secret("group:data/db-password"),
                    secret("group:infra/db-password"),
                ],
            })
        );
        assert_eq!(
            policy.resolve_secret(dev, &unknown, now()),
            Err(SecretLookupError::NotGranted(unknown))
        );

        // Without alice's set, aws-key is ambiguous between the groups as well.
        let policy = secret_policy(&[]);
        let dev = policy.environment(&env_id("dev")).unwrap();
        assert!(matches!(
            policy.resolve_secret(dev, &aws, now()),
            Err(SecretLookupError::Ambiguous { .. })
        ));

        // A single candidate needs no owner.
        let policy = Policy::with_secrets(
            vec![secret_set("cloud", "aws-key")],
            BTreeMap::from([
                (user("alice"), Attachment::default()),
                (group("infra"), granted(&["cloud"])),
            ]),
            vec![environment("dev", user("alice"), &["infra"])],
            declare(&[("group:infra", &["aws-key"])]),
        )
        .unwrap();
        let dev = policy.environment(&env_id("dev")).unwrap();
        assert_eq!(
            policy.resolve_secret(dev, &aws, now()),
            Ok(secret("group:infra/aws-key"))
        );
    }

    #[test]
    fn approved_sets_bind_their_secrets_to_the_principal_that_offered_them() {
        // alice may request `mine`; infra offers `cloud` (which alice may not request).
        let mut policy = Policy::with_secrets(
            vec![
                secret_set("mine", "aws-key"),
                secret_set("cloud", "aws-key"),
            ],
            BTreeMap::from([
                (
                    user("alice"),
                    Attachment {
                        granted: Vec::new(),
                        requestable: vec![set_id("mine")],
                        selectable: Vec::new(),
                    },
                ),
                (
                    group("infra"),
                    Attachment {
                        granted: Vec::new(),
                        requestable: vec![set_id("cloud")],
                        selectable: Vec::new(),
                    },
                ),
            ]),
            vec![environment("dev", user("alice"), &["infra"])],
            declare(&[("user:alice", &["aws-key"]), ("group:infra", &["aws-key"])]),
        )
        .unwrap();
        for (id, set) in [("r-mine", "mine"), ("r-cloud", "cloud")] {
            policy
                .submit_request(request(id, "dev", vec![RequestedItem::Set(set_id(set))]))
                .unwrap();
            policy
                .approve_request(&request_id(id), &alice(), now(), None)
                .unwrap();
        }
        let dev = policy.environment(&env_id("dev")).unwrap();
        let mut granted: Vec<String> = policy
            .secret_grants(dev, now())
            .map(|g| g.permission.to_string())
            .collect();
        granted.sort();
        assert_eq!(
            granted,
            vec!["secret group:infra/aws-key", "secret user:alice/aws-key"]
        );
        assert_eq!(
            policy.resolve_secret(dev, &SecretName::new("aws-key").unwrap(), now()),
            Ok(secret("user:alice/aws-key"))
        );
    }

    #[test]
    fn bare_names_in_requests_resolve_over_declared_secrets() {
        let policy = secret_policy(&[]);
        let dev = policy.environment(&env_id("dev")).unwrap();
        assert_eq!(
            policy.resolve_declared_secret(dev, &SecretName::new("aws-key").unwrap()),
            Ok(secret("user:alice/aws-key"))
        );
        assert!(matches!(
            policy.resolve_declared_secret(dev, &SecretName::new("db-password").unwrap()),
            Err(SecretLookupError::Ambiguous { .. })
        ));
        assert!(matches!(
            policy.resolve_declared_secret(dev, &SecretName::new("nothing").unwrap()),
            Err(SecretLookupError::NotGranted(_))
        ));
    }

    #[test]
    fn ad_hoc_secret_requests_need_a_declared_secret_of_the_environments_principals() {
        let mut policy = secret_policy(&[]);
        let ask = |secret: &str| {
            request(
                "r",
                "dev",
                vec![RequestedItem::Permission(Permission::Secret {
                    secret: secret.parse().unwrap(),
                    scope: crate::Scope::new(),
                    inject: Vec::new(),
                    ssh: Vec::new(),
                })],
            )
        };
        for (secret, available) in [
            ("group:infra/aws-key", true),
            ("user:alice/aws-key", true),
            ("user:bob/aws-key", false),
            ("user:alice/not-declared", false),
            ("group:ghosts/aws-key", false),
        ] {
            let mut policy = policy.clone();
            let result = policy.submit_request(ask(secret));
            assert_eq!(result.is_ok(), available, "{secret}: {result:?}");
            if !available {
                assert!(matches!(
                    result.unwrap_err(),
                    PolicyError::SecretNotAvailable { .. }
                ));
            }
        }
        // Once approved, the ad hoc secret is granted as asked.
        policy
            .submit_request(ask("group:data/db-password"))
            .unwrap();
        policy
            .approve_request(&request_id("r"), &alice(), now(), None)
            .unwrap();
        let dev = policy.environment(&env_id("dev")).unwrap();
        assert!(
            policy
                .secret_grants(dev, now())
                .any(
                    |g| g.permission.to_string() == "secret group:data/db-password"
                        && matches!(g.provenance, Provenance::Approved { .. })
                )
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

    fn reaching(owner: &str, environment: Option<&str>, ports: &[&str]) -> Permission {
        let ports: Vec<String> = ports.iter().map(|p| (*p).to_owned()).collect();
        Permission::Environment(
            crate::EnvironmentAccess::from_parts(owner, environment, &ports).unwrap(),
        )
    }

    /// An environment at `address`, opening `serve` (the port, and where inside it leads).
    fn serving(
        id: &str,
        owner: Principal,
        address: &str,
        serve: &[(u16, &str)],
    ) -> IsolatedEnvironment {
        let mut env = environment(id, owner, &[]);
        env.addresses = BTreeSet::from([format!("{address}/32").parse().unwrap()]);
        env.serve = serve
            .iter()
            .map(|(port, to)| (*port, to.parse().unwrap()))
            .collect();
        env
    }

    /// `hermes`, of the group of that name, reaches every environment of group research on
    /// 9900; alice's `writer` reaches the one called `researcher-agent` on 9900 to 9902.
    /// `researcher` is who has the name `researcher-agent`, if anyone. `archive`, of group
    /// research too, opens a port no set has.
    fn agents(researcher: Option<Principal>) -> Policy {
        let mut environments = vec![
            serving("hermes", group("hermes"), "10.0.0.1", &[]),
            serving("writer", user("alice"), "10.0.0.2", &[]),
            serving(
                "researcher-2",
                group("research"),
                "10.0.0.12",
                &[(9900, "10.0.0.12:9900")],
            ),
            serving(
                "stranger",
                group("writers"),
                "10.0.0.20",
                &[(9900, "10.0.0.20:9900")],
            ),
            serving(
                "archive",
                group("research"),
                "10.0.0.13",
                &[(8080, "10.0.0.13:8080")],
            ),
        ];
        if let Some(owner) = researcher {
            environments.push(serving(
                "researcher-agent",
                owner,
                "10.0.0.11",
                &[(9900, "10.0.0.11:9900"), (9901, "10.0.0.11:8080")],
            ));
        }
        Policy::new(
            vec![
                PermissionSet::new(
                    set_id("ask-research"),
                    vec![reaching("group:research", None, &["9900"])],
                ),
                PermissionSet::new(
                    set_id("ask-researcher"),
                    vec![reaching(
                        "group:research",
                        Some("researcher-agent"),
                        &["9900-9902"],
                    )],
                ),
            ],
            BTreeMap::from([
                (group("hermes"), granted(&["ask-research"])),
                (user("alice"), granted(&["ask-researcher"])),
                (group("research"), Attachment::default()),
                (group("writers"), Attachment::default()),
            ]),
            environments,
        )
        .unwrap()
    }

    fn reach(policy: &Policy, from: &str, to: &str, port: u16) -> EnvironmentDecision {
        policy.environment_decision(&env_id(from), &env_id(to), port, now())
    }

    fn denied(reason: EnvironmentDenied) -> EnvironmentDecision {
        EnvironmentDecision::Deny(reason)
    }

    #[test]
    fn an_environment_reaches_the_ports_others_open_through_its_grants() {
        let policy = agents(Some(group("research")));

        // The owner's environments, each on the port it opens, led to the address inside.
        match reach(&policy, "hermes", "researcher-agent", 9900) {
            EnvironmentDecision::Allow { grant, to } => {
                assert_eq!(to, "10.0.0.11:9900".parse().unwrap());
                assert_eq!(
                    grant.provenance,
                    Provenance::Static {
                        permission_set: set_id("ask-research"),
                        principal: group("hermes"),
                    }
                );
                assert_eq!(
                    grant.permission.to_string(),
                    "environment group:research/*:9900"
                );
            }
            other => panic!("expected allow, got {other:?}"),
        }
        assert!(matches!(
            reach(&policy, "hermes", "researcher-2", 9900),
            EnvironmentDecision::Allow { to, .. } if to == "10.0.0.12:9900".parse().unwrap()
        ));
        // A port of the name may lead to another one inside.
        assert!(matches!(
            reach(&policy, "writer", "researcher-agent", 9901),
            EnvironmentDecision::Allow { to, .. } if to == "10.0.0.11:8080".parse().unwrap()
        ));

        // The grant says which ports, and the environment which of them it opens.
        assert_eq!(
            reach(&policy, "hermes", "researcher-agent", 9901),
            denied(EnvironmentDenied::PortNotGranted)
        );
        assert_eq!(
            reach(&policy, "hermes", "researcher-agent", 22),
            denied(EnvironmentDenied::PortNotGranted)
        );
        assert_eq!(
            reach(&policy, "writer", "researcher-agent", 9902),
            denied(EnvironmentDenied::NotServed)
        );

        // An access for one environment is for that one; one for an owner, for that owner's.
        assert_eq!(
            reach(&policy, "writer", "researcher-2", 9900),
            denied(EnvironmentDenied::NoMatchingGrant)
        );
        assert_eq!(
            reach(&policy, "hermes", "stranger", 9900),
            denied(EnvironmentDenied::NoMatchingGrant)
        );
        // What is not there is not told from what is not granted, to who could not get there.
        assert_eq!(
            reach(&policy, "hermes", "nobody", 9900),
            denied(EnvironmentDenied::NoMatchingGrant)
        );
        // Being reached lets nothing reach back.
        assert_eq!(
            reach(&policy, "researcher-agent", "hermes", 9900),
            denied(EnvironmentDenied::NoMatchingGrant)
        );
        assert_eq!(
            reach(&policy, "ghost", "researcher-agent", 9900),
            denied(EnvironmentDenied::UnknownEnvironment)
        );

        // Known by name to those with an access that covers it, on whatever port.
        let covered = |from: &str, to: &str| {
            policy
                .environment_covered(&env_id(from), &env_id(to), now())
                .map(|grant| grant.permission.to_string())
        };
        assert_eq!(
            covered("hermes", "researcher-agent"),
            Ok("environment group:research/*:9900".to_owned())
        );
        assert_eq!(
            covered("writer", "researcher-agent"),
            Ok("environment group:research/researcher-agent:9900-9902".to_owned())
        );
        assert_eq!(
            covered("writer", "researcher-2"),
            Err(EnvironmentDenied::NoMatchingGrant)
        );
        assert_eq!(
            covered("hermes", "stranger"),
            Err(EnvironmentDenied::NoMatchingGrant)
        );
        assert_eq!(
            covered("ghost", "researcher-agent"),
            Err(EnvironmentDenied::UnknownEnvironment)
        );

        // Such an access is no access to a host: no name is resolved or reached through it.
        let hermes = policy.environment(&env_id("hermes")).unwrap();
        let grants: Vec<Grant> = policy.effective_grants(hermes, now()).collect();
        assert_eq!(grants.len(), 1);
        for host in [
            "researcher-agent",
            "researcher-agent.env.mondenkind.internal",
        ] {
            assert!(!grants[0].permission.covers_domain(&name(host)), "{host}");
            assert!(
                !grants[0].permission.allows_tcp(&name(host), 9900),
                "{host}"
            );
            assert!(
                !policy
                    .check_domain(&env_id("hermes"), &name(host), now())
                    .is_allowed(),
                "{host}"
            );
            assert!(
                !policy
                    .tcp_decision(&env_id("hermes"), &name(host), 9900, now())
                    .is_allowed(),
                "{host}"
            );
        }
    }

    #[test]
    fn what_an_environment_reaches_now_is_listed_with_the_ports_open_to_it() {
        let reached = |policy: &Policy, from: &str| -> Vec<(String, Vec<u16>)> {
            let environment = policy.environment(&env_id(from)).unwrap();
            policy
                .reached_environments(environment, now())
                .into_iter()
                .map(|reached| (reached.environment.id.to_string(), reached.ports))
                .collect()
        };
        let named = |entries: &[(&str, &[u16])]| -> Vec<(String, Vec<u16>)> {
            entries
                .iter()
                .map(|(name, ports)| ((*name).to_owned(), ports.to_vec()))
                .collect()
        };
        let policy = agents(Some(group("research")));
        // Every environment of the owner's, by name: with the ports it opens that the grant
        // has, which may be none of them.
        assert_eq!(
            reached(&policy, "hermes"),
            named(&[
                ("archive", &[]),
                ("researcher-2", &[9900]),
                ("researcher-agent", &[9900]),
            ])
        );
        // The one environment named, on the ports of the grant that it opens.
        assert_eq!(
            reached(&policy, "writer"),
            named(&[("researcher-agent", &[9900, 9901])])
        );
        // Being reached is reaching nothing, and neither is being of the same owner.
        for from in ["researcher-agent", "researcher-2", "stranger"] {
            assert_eq!(reached(&policy, from), named(&[]), "{from}");
        }

        // The name with another owner is not among what the grants reach.
        let taken = agents(Some(group("writers")));
        assert_eq!(
            reached(&taken, "hermes"),
            named(&[("archive", &[]), ("researcher-2", &[9900])])
        );
        assert_eq!(reached(&taken, "writer"), named(&[]));
    }

    #[test]
    fn a_name_that_passes_to_another_owner_is_not_what_was_granted() {
        // The name with another owner, who opens the same port.
        let taken = agents(Some(group("writers")));
        assert_eq!(
            reach(&taken, "writer", "researcher-agent", 9900),
            denied(EnvironmentDenied::NotThere)
        );
        assert_eq!(
            reach(&taken, "hermes", "researcher-agent", 9900),
            denied(EnvironmentDenied::NoMatchingGrant)
        );
        assert_eq!(
            taken.environment_covered(&env_id("writer"), &env_id("researcher-agent"), now()),
            Err(EnvironmentDenied::NotThere)
        );
        assert_eq!(
            taken.environment_covered(&env_id("hermes"), &env_id("researcher-agent"), now()),
            Err(EnvironmentDenied::NoMatchingGrant)
        );
        // The owner's other environments are reached as before.
        assert!(reach(&taken, "hermes", "researcher-2", 9900).is_allowed());

        // The name with nobody: said to the one whose access names it, and to nobody else.
        let gone = agents(None);
        assert_eq!(
            reach(&gone, "writer", "researcher-agent", 9900),
            denied(EnvironmentDenied::NotThere)
        );
        assert_eq!(
            reach(&gone, "hermes", "researcher-agent", 9900),
            denied(EnvironmentDenied::NoMatchingGrant)
        );

        // Back with its owner, it is reached again.
        let back = agents(Some(group("research")));
        assert!(reach(&back, "writer", "researcher-agent", 9900).is_allowed());
    }

    #[test]
    fn an_approved_set_reaches_other_environments_until_it_ends() {
        let mut policy = Policy::new(
            vec![PermissionSet::new(
                set_id("ask-research"),
                vec![reaching("group:research", None, &["9900"])],
            )],
            BTreeMap::from([
                (
                    user("alice"),
                    Attachment {
                        granted: Vec::new(),
                        requestable: vec![set_id("ask-research")],
                        selectable: Vec::new(),
                    },
                ),
                (group("research"), Attachment::default()),
            ]),
            vec![
                serving("writer", user("alice"), "10.0.0.2", &[]),
                serving(
                    "researcher-agent",
                    group("research"),
                    "10.0.0.11",
                    &[(9900, "10.0.0.11:9900")],
                ),
            ],
        )
        .unwrap();
        assert_eq!(
            reach(&policy, "writer", "researcher-agent", 9900),
            denied(EnvironmentDenied::NoMatchingGrant)
        );
        policy
            .submit_request(request(
                "r1",
                "writer",
                vec![RequestedItem::Set(set_id("ask-research"))],
            ))
            .unwrap();
        assert!(!reach(&policy, "writer", "researcher-agent", 9900).is_allowed());
        let until = at("2026-11-05T13:00:00Z");
        policy
            .approve_request(&request_id("r1"), &alice(), now(), Some(until))
            .unwrap();
        assert!(matches!(
            reach(&policy, "writer", "researcher-agent", 9900),
            EnvironmentDecision::Allow { grant, .. }
                if matches!(&grant.provenance, Provenance::Approved { permission_set: Some(set), .. } if *set == set_id("ask-research"))
        ));
        assert_eq!(
            policy.environment_decision(
                &env_id("writer"),
                &env_id("researcher-agent"),
                9900,
                until
            ),
            denied(EnvironmentDenied::NoMatchingGrant)
        );
    }

    #[test]
    fn access_to_other_environments_is_not_asked_for_by_itself() {
        let mut policy = agents(Some(group("research")));
        // alice approves for `writer`, and would be the one to approve this for herself.
        let error = policy
            .submit_request(request(
                "r1",
                "writer",
                vec![RequestedItem::Permission(reaching(
                    "group:writers",
                    None,
                    &["9900"],
                ))],
            ))
            .unwrap_err();
        assert_eq!(
            error,
            PolicyError::EnvironmentNotRequestable(request_id("r1"))
        );
        assert!(policy.request(&request_id("r1")).is_none());
        assert_eq!(
            reach(&policy, "writer", "stranger", 9900),
            denied(EnvironmentDenied::NoMatchingGrant)
        );
    }

    #[test]
    fn what_an_environment_opens_leads_into_it_and_sets_reach_owners_there_are() {
        let build = |serve: &[(u16, &str)]| {
            Policy::new(
                Vec::new(),
                declared(),
                vec![serving("dev", user("alice"), "10.0.0.5", serve)],
            )
        };
        assert!(build(&[(9900, "10.0.0.5:9900"), (80, "10.0.0.5:8080")]).is_ok());
        // The proxy's own loopback, another environment's address, anything else: refused.
        for outside in ["127.0.0.1:9090", "10.0.0.6:9900", "[::1]:9900"] {
            assert_eq!(
                build(&[(9900, outside)]).unwrap_err(),
                PolicyError::ServeTarget {
                    environment: env_id("dev"),
                    port: 9900,
                    to: outside.parse().unwrap(),
                },
                "{outside}"
            );
        }
        assert_eq!(
            build(&[(0, "10.0.0.5:9900")]).unwrap_err(),
            PolicyError::ServePort {
                environment: env_id("dev"),
                port: 0,
                to: "10.0.0.5:9900".parse().unwrap(),
            }
        );
        assert_eq!(
            build(&[(9900, "10.0.0.5:0")]).unwrap_err(),
            PolicyError::ServePort {
                environment: env_id("dev"),
                port: 9900,
                to: "10.0.0.5:0".parse().unwrap(),
            }
        );
        // An environment without addresses has nowhere inside to lead to.
        let mut nowhere = environment("dev", user("alice"), &[]);
        nowhere.serve.insert(9900, "10.0.0.5:9900".parse().unwrap());
        assert!(matches!(
            Policy::new(Vec::new(), declared(), vec![nowhere]).unwrap_err(),
            PolicyError::ServeTarget { .. }
        ));

        // A set reaches the environments of a declared principal.
        let error = Policy::new(
            vec![PermissionSet::new(
                set_id("ask-research"),
                vec![reaching("group:reserach", None, &["9900"])],
            )],
            declared(),
            Vec::new(),
        )
        .unwrap_err();
        assert_eq!(
            error,
            PolicyError::UnknownEnvironmentOwner {
                permission_set: set_id("ask-research"),
                owner: group("reserach"),
            }
        );
        assert_eq!(
            error.to_string(),
            "permission set ask-research: group:reserach, whose environments it reaches, is not a declared user or group"
        );
    }

    // ---- temporary secrets ----

    fn pulumi_injection() -> Injection {
        Injection::new(
            DomainMatcher::Exact(name("api.pulumi.com")),
            "Authorization",
            "token {value}",
        )
        .unwrap()
    }

    fn temporary(secret: &str, readable: bool, inject: Vec<Injection>) -> RequestedItem {
        RequestedItem::TemporarySecret {
            secret: SecretName::new(secret).unwrap(),
            readable,
            inject,
        }
    }

    fn domain_item(domain: &str) -> RequestedItem {
        RequestedItem::Permission(exact(domain))
    }

    fn declaration(
        id: &str,
        env: &str,
        items: Vec<RequestedItem>,
        requested_for: Option<SignedDuration>,
    ) -> PermissionRequest {
        PermissionRequest::new(
            request_id(id),
            env_id(env),
            items,
            "pulumi up on stack dev",
            requested_for,
            now(),
        )
        .unwrap()
    }

    /// `temporary-pulumi`, put into `api.pulumi.com`'s `Authorization` for 2h, with the host.
    fn pulumi(id: &str, env: &str) -> PermissionRequest {
        declaration(
            id,
            env,
            vec![
                domain_item("api.pulumi.com"),
                temporary("temporary-pulumi", false, vec![pulumi_injection()]),
            ],
            Some(SignedDuration::from_hours(2)),
        )
    }

    /// alice owns `dev` and `dev2`, bob owns `other`. `dev2` is given alice's `pulumi-org`,
    /// which puts her `org-token` into the `Authorization` of every host under pulumi.com.
    /// alice may request `nodejs`.
    fn temporary_policy() -> Policy {
        let mut org = PermissionSet::new(set_id("pulumi-org"), Vec::new());
        let mut token = crate::SecretParameter::new(SecretName::new("org-token").unwrap());
        token.inject.push(
            Injection::new(
                DomainMatcher::Suffix(name("pulumi.com")),
                "authorization",
                "token {value}",
            )
            .unwrap(),
        );
        org.secrets.push(token);
        let mut dev2 = environment("dev2", user("alice"), &[]);
        dev2.permission_sets.push(set_id("pulumi-org"));
        Policy::new(
            vec![suffix_set("nodejs", &["npmjs.org"]), org],
            BTreeMap::from([
                (
                    user("alice"),
                    Attachment {
                        granted: Vec::new(),
                        requestable: vec![set_id("nodejs")],
                        selectable: vec![set_id("pulumi-org")],
                    },
                ),
                (user("bob"), Attachment::default()),
            ]),
            vec![
                environment("dev", user("alice"), &[]),
                dev2,
                environment("other", user("bob"), &[]),
            ],
        )
        .unwrap()
    }

    fn problem(policy: &Policy, request: &PermissionRequest) -> TemporarySecretProblem {
        match policy.check_submission(request).unwrap_err() {
            PolicyError::TemporarySecret {
                request: id,
                problem,
            } => {
                assert_eq!(id, request.id);
                problem
            }
            other => panic!("not a problem of the declaration: {other}"),
        }
    }

    fn temporary_grants(policy: &Policy, env: &str, at: Timestamp) -> Vec<Grant> {
        policy
            .effective_grants(policy.environment(&env_id(env)).unwrap(), at)
            .filter(|grant| {
                grant
                    .permission
                    .secret()
                    .is_some_and(|(secret, _)| secret.name.is_temporary())
            })
            .collect()
    }

    #[test]
    fn a_temporary_secret_is_approved_by_its_value_alone_and_granted_to_its_environment() {
        let mut policy = temporary_policy();
        policy.submit_request(pulumi("r1", "dev")).unwrap();
        let id = request_id("r1");
        let approved_at = at("2026-11-05T12:10:00Z");
        let expires_at = at("2026-11-05T14:10:00Z");

        // No approving it without the value, whoever asks and however.
        for expiry in [Some(expires_at), None] {
            assert_eq!(
                policy.approve_request(&id, &alice(), approved_at, expiry),
                Err(PolicyError::ValueRequired(id.clone()))
            );
        }
        assert_eq!(
            PolicyError::ValueRequired(id.clone()).to_string(),
            "request r1 declares a temporary secret, and only giving its value approves it: mondenkind user secret fill r1"
        );
        assert!(policy.request(&id).unwrap().is_pending());
        // A value is for a request that declares a secret.
        policy
            .submit_request(request(
                "r2",
                "dev",
                vec![RequestedItem::Set(set_id("nodejs"))],
            ))
            .unwrap();
        assert_eq!(
            policy.approve_with_value(&request_id("r2"), &alice(), approved_at, None),
            Err(PolicyError::NoTemporarySecret(request_id("r2")))
        );
        // Only who approves for the environment gives the value, and for no longer than a
        // temporary secret lasts.
        assert!(matches!(
            policy.approve_with_value(
                &id,
                &UserId::new("bob").unwrap(),
                approved_at,
                Some(expires_at)
            ),
            Err(PolicyError::NotAnApprover { .. })
        ));
        assert_eq!(
            policy.approve_with_value(
                &id,
                &alice(),
                approved_at,
                Some(approved_at + SignedDuration::from_hours(25))
            ),
            Err(PolicyError::ApprovalTooLong {
                request: id.clone(),
                max: DEFAULT_TEMPORARY_SECRET_MAX_DURATION,
            })
        );
        policy
            .approve_with_value(&id, &alice(), approved_at, Some(expires_at))
            .unwrap();

        // The owner's secret, put into the declared header, for `dev` and no other of
        // alice's environments; until it expires.
        let grants = temporary_grants(&policy, "dev", approved_at);
        assert_eq!(grants.len(), 1);
        assert_eq!(
            grants[0].permission,
            Permission::Secret {
                secret: secret("user:alice/temporary-pulumi"),
                scope: Scope::new(),
                inject: vec![pulumi_injection()],
                ssh: Vec::new(),
            }
        );
        let injected = policy.injections(&env_id("dev"), &name("api.pulumi.com"), approved_at);
        assert_eq!(injected.len(), 1);
        assert_eq!(injected[0].secret, secret("user:alice/temporary-pulumi"));
        assert!(
            policy
                .check_domain(&env_id("dev"), &name("api.pulumi.com"), approved_at)
                .is_allowed()
        );
        assert!(temporary_grants(&policy, "dev2", approved_at).is_empty());
        assert!(temporary_grants(&policy, "other", approved_at).is_empty());
        assert!(temporary_grants(&policy, "dev", expires_at).is_empty());
        let request = policy.request(&id).unwrap();
        assert!(policy.in_force(request, approved_at));
        assert!(!policy.in_force(request, expires_at));
    }

    #[test]
    fn a_declaration_is_taken_only_as_it_must_be() {
        let policy = temporary_policy();
        let two_hours = Some(SignedDuration::from_hours(2));
        let declare = |items: Vec<RequestedItem>, requested_for| {
            declaration("r9", "dev", items, requested_for)
        };
        policy.check_submission(&pulumi("r1", "dev")).unwrap();
        // Read by the environment, without going anywhere: as good.
        policy
            .check_submission(&declare(
                vec![temporary("temporary-db", true, vec![])],
                two_hours,
            ))
            .unwrap();

        // The name is a temporary secret's.
        assert_eq!(
            problem(
                &policy,
                &declare(vec![temporary("pulumi", true, vec![])], two_hours)
            ),
            TemporarySecretProblem::Name(SecretName::new("pulumi").unwrap())
        );
        // It goes somewhere, or is read.
        assert_eq!(
            problem(
                &policy,
                &declare(
                    vec![temporary("temporary-pulumi", false, vec![])],
                    two_hours
                )
            ),
            TemporarySecretProblem::NoUse
        );
        // It lasts a time, within the limit.
        assert_eq!(
            problem(
                &policy,
                &declare(vec![temporary("temporary-pulumi", true, vec![])], None)
            ),
            TemporarySecretProblem::NoDuration
        );
        assert_eq!(
            problem(
                &policy,
                &declare(
                    vec![temporary("temporary-pulumi", true, vec![])],
                    Some(SignedDuration::from_hours(25))
                )
            ),
            TemporarySecretProblem::TooLong {
                max: DEFAULT_TEMPORARY_SECRET_MAX_DURATION
            }
        );
        let mut short = temporary_policy();
        short.set_request_limits(RequestLimits {
            temporary_secret_max_duration: SignedDuration::from_hours(1),
            ..RequestLimits::default()
        });
        assert_eq!(
            problem(&short, &pulumi("r1", "dev")),
            TemporarySecretProblem::TooLong {
                max: SignedDuration::from_hours(1)
            }
        );
        // The limit of the domains beside it counts as well.
        let mut domains = temporary_policy();
        domains.set_request_limits(RequestLimits {
            default_max_duration: Some(SignedDuration::from_mins(30)),
            ..RequestLimits::default()
        });
        assert_eq!(
            problem(&domains, &pulumi("r1", "dev")),
            TemporarySecretProblem::TooLong {
                max: SignedDuration::from_mins(30)
            }
        );
        // To hosts named in full.
        for written in ["*.pulumi.com", "regex:^api\\.pulumi\\.com$"] {
            let matcher: DomainMatcher = written.parse().unwrap();
            let injection =
                Injection::new(matcher.clone(), "Authorization", "token {value}").unwrap();
            assert_eq!(
                problem(
                    &policy,
                    &declare(
                        vec![temporary("temporary-pulumi", false, vec![injection])],
                        two_hours
                    )
                ),
                TemporarySecretProblem::NotExactHost(matcher),
                "{written}"
            );
        }
        // Into a header nothing is put into yet: `dev2` has the org's token there.
        let taken = TemporarySecretProblem::HeaderTaken {
            host: name("api.pulumi.com"),
            header: "Authorization".to_owned(),
        };
        assert_eq!(problem(&policy, &pulumi("r9", "dev2")), taken);
        // Nor twice in one declaration.
        assert_eq!(
            problem(
                &policy,
                &declare(
                    vec![temporary(
                        "temporary-pulumi",
                        false,
                        vec![pulumi_injection(), pulumi_injection()]
                    )],
                    two_hours
                )
            ),
            taken
        );
        // One temporary secret, and beside it domains only.
        assert_eq!(
            problem(
                &policy,
                &declare(
                    vec![
                        temporary("temporary-a", true, vec![]),
                        temporary("temporary-b", true, vec![])
                    ],
                    two_hours
                )
            ),
            TemporarySecretProblem::Several
        );
        let limited = RequestedItem::Permission(Permission::Http(
            crate::HttpAccess::from_parts("api.pulumi.com", Some(&["GET".to_owned()]), None)
                .unwrap(),
        ));
        policy
            .check_submission(&declare(
                vec![limited, temporary("temporary-pulumi", true, vec![])],
                two_hours,
            ))
            .unwrap();
        for (other, said) in [
            (
                RequestedItem::Set(set_id("nodejs")),
                "permission set nodejs",
            ),
            (
                RequestedItem::Permission(Permission::Tcp(
                    crate::TcpAccess::from_parts("db.example.com", &["5432".to_owned()]).unwrap(),
                )),
                "raw TCP",
            ),
            (
                RequestedItem::Permission(Permission::Gcp(crate::GcpRole::new("deploy").unwrap())),
                "a GCP role",
            ),
        ] {
            assert_eq!(
                problem(
                    &policy,
                    &declare(
                        vec![other, temporary("temporary-pulumi", true, vec![])],
                        two_hours
                    )
                ),
                TemporarySecretProblem::OtherItem(said.to_owned())
            );
        }
    }

    #[test]
    fn a_temporary_secret_s_name_is_its_owner_s_once_and_asked_for_by_nobody() {
        let mut policy = temporary_policy();
        policy.submit_request(pulumi("r1", "dev")).unwrap();
        // Not by another environment of the owner's while it waits for its value...
        let elsewhere = declaration(
            "r2",
            "dev2",
            vec![temporary("temporary-pulumi", true, vec![])],
            Some(SignedDuration::from_hours(2)),
        );
        assert_eq!(
            problem(&policy, &elsewhere),
            TemporarySecretProblem::Taken {
                secret: secret("user:alice/temporary-pulumi"),
                request: request_id("r1"),
            }
        );
        // ...nor by the same one, into the same header again.
        assert_eq!(
            problem(&policy, &pulumi("r3", "dev")),
            TemporarySecretProblem::HeaderTaken {
                host: name("api.pulumi.com"),
                header: "Authorization".to_owned(),
            }
        );
        // Another owner names their own.
        let mut bobs = pulumi("r4", "other");
        bobs.items[1] = temporary("temporary-pulumi", true, vec![]);
        policy.check_submission(&bobs).unwrap();
        // In force, it keeps the name.
        policy
            .approve_with_value(
                &request_id("r1"),
                &alice(),
                now(),
                Some(now() + SignedDuration::from_hours(2)),
            )
            .unwrap();
        assert!(matches!(
            problem(&policy, &elsewhere),
            TemporarySecretProblem::Taken { .. }
        ));
        // Expired, it leaves the name, and the header.
        let later = |mut request: PermissionRequest| {
            request.requested_at = now() + SignedDuration::from_hours(2);
            request
        };
        policy.check_submission(&later(elsewhere.clone())).unwrap();
        policy
            .check_submission(&later(pulumi("r3", "dev")))
            .unwrap();

        // A temporary secret is asked for by nobody, by its name or in full.
        for name in ["temporary-pulumi", "temporary-other"] {
            let asking = request(
                "r5",
                "dev2",
                vec![RequestedItem::Permission(Permission::Secret {
                    secret: secret(&format!("user:alice/{name}")),
                    scope: Scope::new(),
                    inject: Vec::new(),
                    ssh: Vec::new(),
                })],
            );
            assert_eq!(
                policy.check_submission(&asking),
                Err(PolicyError::TemporarySecretRequested {
                    request: request_id("r5"),
                    secret: secret(&format!("user:alice/{name}")),
                })
            );
        }
        // Nor does a set name one.
        let error = Policy::new(
            vec![secret_set("sneaky", "temporary-pulumi")],
            BTreeMap::from([(user("alice"), granted(&["sneaky"]))]),
            Vec::new(),
        )
        .unwrap_err();
        assert_eq!(
            error,
            PolicyError::TemporarySecretInSet {
                permission_set: set_id("sneaky"),
                secret: SecretName::new("temporary-pulumi").unwrap(),
            }
        );
    }

    #[test]
    fn a_request_that_declares_a_secret_is_given_back_by_its_environment_alone() {
        let mut policy = temporary_policy();
        policy.submit_request(pulumi("r1", "dev")).unwrap();
        let id = request_id("r1");
        let released_at = now() + SignedDuration::from_mins(30);
        // Not before it is approved.
        assert_eq!(
            policy.release_request(&id, &env_id("dev"), released_at),
            Err(PolicyError::NotInForce {
                request: id.clone(),
                state: OutOfForce::Pending,
            })
        );
        policy
            .approve_with_value(
                &id,
                &alice(),
                now(),
                Some(now() + SignedDuration::from_hours(2)),
            )
            .unwrap();
        // Not by another environment, of the owner's or not.
        for other in ["dev2", "other", "gone"] {
            assert_eq!(
                policy.release_request(&id, &env_id(other), released_at),
                Err(PolicyError::UnknownRequest(id.clone())),
                "{other}"
            );
        }
        policy
            .release_request(&id, &env_id("dev"), released_at)
            .unwrap();
        assert_eq!(
            policy.request(&id).unwrap().state,
            RequestState::Released { at: released_at }
        );
        assert!(temporary_grants(&policy, "dev", released_at).is_empty());
        assert!(!policy.in_force(policy.request(&id).unwrap(), released_at));
    }

    #[test]
    fn an_environment_gives_back_any_approval_in_force_and_nothing_else() {
        let mut policy = temporary_policy();
        let nodejs = |id: &str| request(id, "dev", vec![RequestedItem::Set(set_id("nodejs"))]);
        let reaches = |policy: &Policy, at: Timestamp| {
            policy
                .check_domain(&env_id("dev"), &name("registry.npmjs.org"), at)
                .is_allowed()
        };
        let released_at = now() + SignedDuration::from_mins(30);
        let ends_at = now() + SignedDuration::from_hours(1);

        // A request that declares no temporary secret is given back as well.
        policy.submit_request(nodejs("r1")).unwrap();
        let r1 = request_id("r1");
        policy
            .approve_request(&r1, &alice(), now(), Some(ends_at))
            .unwrap();
        assert!(reaches(&policy, released_at));
        // Not by another environment, of the owner's or not: to it the request is unknown.
        for other in ["dev2", "other", "gone"] {
            assert_eq!(
                policy.release_request(&r1, &env_id(other), released_at),
                Err(PolicyError::UnknownRequest(r1.clone())),
                "{other}"
            );
        }
        assert_eq!(
            policy.release_request(&request_id("nope"), &env_id("dev"), released_at),
            Err(PolicyError::UnknownRequest(request_id("nope")))
        );
        policy
            .release_request(&r1, &env_id("dev"), released_at)
            .unwrap();
        assert_eq!(
            policy.request(&r1).unwrap().state,
            RequestState::Released { at: released_at }
        );
        assert!(!reaches(&policy, released_at));

        // What is not in force is refused, saying what it is.
        let refusal = |policy: &mut Policy, id: &str, at: Timestamp| {
            let error = policy
                .release_request(&request_id(id), &env_id("dev"), at)
                .unwrap_err();
            let PolicyError::NotInForce { request, state } = &error else {
                panic!("{id}: {error}");
            };
            assert_eq!(*request, request_id(id));
            (state.clone(), error.to_string())
        };
        assert_eq!(
            refusal(&mut policy, "r1", released_at),
            (
                OutOfForce::Released,
                "request r1 is given back already; only an approval in force is given back"
                    .to_owned()
            )
        );
        policy.submit_request(nodejs("pending")).unwrap();
        assert_eq!(
            refusal(&mut policy, "pending", released_at).0,
            OutOfForce::Pending
        );
        policy.submit_request(nodejs("denied")).unwrap();
        policy
            .deny_request(&request_id("denied"), &alice(), now(), None)
            .unwrap();
        assert_eq!(
            refusal(&mut policy, "denied", released_at),
            (
                OutOfForce::Denied(alice()),
                "request denied is denied by alice; only an approval in force is given back"
                    .to_owned()
            )
        );
        let mut expired = nodejs("expired");
        expired.requested_at = now() - SignedDuration::from_hours(48);
        policy.submit_request(expired).unwrap();
        policy.expire_overdue_requests(now());
        assert_eq!(
            refusal(&mut policy, "expired", released_at).0,
            OutOfForce::Expired
        );
        policy.submit_request(nodejs("revoked")).unwrap();
        policy
            .approve_request(&request_id("revoked"), &alice(), now(), None)
            .unwrap();
        policy
            .revoke_request(&request_id("revoked"), &alice(), now())
            .unwrap();
        assert_eq!(
            refusal(&mut policy, "revoked", released_at).0,
            OutOfForce::Revoked(alice())
        );
        // Approved still, but past its expiry: nothing is left to give back.
        policy.submit_request(nodejs("lapsed")).unwrap();
        policy
            .approve_request(&request_id("lapsed"), &alice(), now(), Some(ends_at))
            .unwrap();
        assert_eq!(
            refusal(&mut policy, "lapsed", ends_at),
            (
                OutOfForce::Lapsed(ends_at),
                "request lapsed is approved until 2026-11-05T13:00:00Z, which has passed; only an approval in force is given back"
                    .to_owned()
            )
        );
        assert!(matches!(
            policy.request(&request_id("lapsed")).unwrap().state,
            RequestState::Approved { .. }
        ));
    }

    #[test]
    fn a_temporary_secret_is_not_in_force_where_its_environment_is_another_owner_s() {
        let mut policy = temporary_policy();
        policy.submit_request(pulumi("r1", "dev")).unwrap();
        policy
            .approve_with_value(
                &request_id("r1"),
                &alice(),
                now(),
                Some(now() + SignedDuration::from_hours(2)),
            )
            .unwrap();
        let request = policy.request(&request_id("r1")).unwrap().clone();
        // `dev` is bob's now.
        let mut moved = Policy::new(
            vec![suffix_set("nodejs", &["npmjs.org"])],
            declared(),
            vec![environment("dev", user("bob"), &[])],
        )
        .unwrap();
        moved.restore_request(request.clone()).unwrap();
        assert!(!moved.in_force(&request, now()));
        assert!(temporary_grants(&moved, "dev", now()).is_empty());
        // Its name stays alice's until the approval expires: should `dev` be hers again
        // before then, its grant would take the value of whatever else had the name.
        let mut kept_by_alice = Policy::new(
            vec![suffix_set("nodejs", &["npmjs.org"])],
            declared(),
            vec![
                environment("dev", user("bob"), &[]),
                environment("dev2", user("alice"), &[]),
            ],
        )
        .unwrap();
        kept_by_alice.restore_request(request.clone()).unwrap();
        let mut again = declaration(
            "r2",
            "dev2",
            vec![temporary("temporary-pulumi", true, vec![])],
            Some(SignedDuration::from_hours(1)),
        );
        assert_eq!(
            problem(&kept_by_alice, &again),
            TemporarySecretProblem::Taken {
                secret: secret("user:alice/temporary-pulumi"),
                request: request_id("r1"),
            }
        );
        again.requested_at = now() + SignedDuration::from_hours(2);
        kept_by_alice.check_submission(&again).unwrap();
        // `dev` is no more.
        let mut gone = Policy::new(Vec::new(), declared(), Vec::new()).unwrap();
        gone.restore_request(request.clone()).unwrap();
        assert!(!gone.in_force(&request, now()));
    }

    #[test]
    fn a_value_is_given_only_where_no_other_request_in_force_has_the_name() {
        // Two requests of alice's under one name, as no declaration made now would let
        // there be: one approved, and one waiting.
        let mut policy = temporary_policy();
        let mut approved = pulumi("r1", "dev");
        approved.owner = Some(user("alice"));
        approved
            .approve(alice(), now(), Some(now() + SignedDuration::from_hours(2)))
            .unwrap();
        policy.restore_request(approved).unwrap();
        let mut waiting = declaration(
            "r2",
            "dev2",
            vec![temporary("temporary-pulumi", true, vec![])],
            Some(SignedDuration::from_hours(1)),
        );
        waiting.owner = Some(user("alice"));
        policy.restore_request(waiting).unwrap();
        let taken = PolicyError::TemporarySecret {
            request: request_id("r2"),
            problem: TemporarySecretProblem::Taken {
                secret: secret("user:alice/temporary-pulumi"),
                request: request_id("r1"),
            },
        };
        let fill = |policy: &mut Policy, at: Timestamp| {
            policy.approve_with_value(
                &request_id("r2"),
                &alice(),
                at,
                Some(at + SignedDuration::from_mins(30)),
            )
        };
        assert_eq!(fill(&mut policy, now()), Err(taken.clone()));
        assert!(policy.request(&request_id("r2")).unwrap().is_pending());
        // Once the other is over, the name is free.
        let mut revoked = policy.clone();
        revoked
            .revoke_request(&request_id("r1"), &alice(), now())
            .unwrap();
        fill(&mut revoked, now()).unwrap();
        // A request given its value does not stand in its own way.
        let mut alone = temporary_policy();
        alone.submit_request(pulumi("r3", "dev")).unwrap();
        alone
            .approve_with_value(
                &request_id("r3"),
                &alice(),
                now(),
                Some(now() + SignedDuration::from_hours(1)),
            )
            .unwrap();
    }
}
