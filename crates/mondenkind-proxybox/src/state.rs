//! The policy with the store behind it.
//!
//! Every component reads the policy through [`SharedPolicy`]; every change to requests goes
//! through [`PersistentPolicy`], which applies it to the policy and records it in the store in
//! the same critical section, so that the store's history is in the order things happened.
//!
//! When the store fails after the policy changed, the change stands in memory and the caller
//! gets [`WriteError::Store`]: an approval that is lost on restart only takes access away,
//! and a lost denial brings the request back as pending, so the safe side is to keep serving.

use std::ops::Deref;
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};

use jiff::Timestamp;
use mondenkind_core::{PermissionRequest, Policy, PolicyError, RequestId, RequestLimits, UserId};
use mondenkind_store::{AuditEvent, Definitions, Store, StoreError, Via};
use tracing::{error, info, warn};

/// Shared, updatable policy. Approvals change it while the components keep reading it.
pub type SharedPolicy = Arc<RwLock<PersistentPolicy>>;

/// Wraps `policy` for sharing.
pub fn share(policy: PersistentPolicy) -> SharedPolicy {
    Arc::new(RwLock::new(policy))
}

/// Shares `policy` over a store that lives only for the test, with no contacts.
#[cfg(test)]
pub(crate) fn shared_in_memory(policy: Policy) -> SharedPolicy {
    shared_in_memory_with(policy, Definitions::default())
}

/// Shares `policy` over a store that lives only for the test, with `definitions` for lookups.
#[cfg(test)]
pub(crate) fn shared_in_memory_with(policy: Policy, definitions: Definitions) -> SharedPolicy {
    share(PersistentPolicy::new(
        policy,
        definitions,
        Arc::new(Store::open_in_memory().expect("in-memory store")),
    ))
}

#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    #[error("store: {0}")]
    Store(#[from] StoreError),
    #[error("the store's definitions do not fit together: {0}")]
    Policy(#[from] PolicyError),
}

/// Read access; a poisoned lock is still readable, the policy has no half-done states.
pub fn read(policy: &SharedPolicy) -> RwLockReadGuard<'_, PersistentPolicy> {
    policy
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub fn write(policy: &SharedPolicy) -> RwLockWriteGuard<'_, PersistentPolicy> {
    policy
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[derive(Debug, thiserror::Error)]
pub enum WriteError {
    /// The policy refused the change; nothing happened.
    #[error(transparent)]
    Policy(#[from] PolicyError),
    /// A permission set narrows a secret beyond its definition; nothing happened.
    #[error(transparent)]
    Scope(#[from] Box<mondenkind_store::ScopeProblem>),
    /// A permission set names an MCP server that is not declared; nothing happened.
    #[error(transparent)]
    McpServer(#[from] mondenkind_store::UnknownMcpServer),
    /// The change took effect but was not recorded.
    #[error("the change took effect but could not be saved and will be lost on restart: {0}")]
    Store(#[from] StoreError),
}

/// A policy whose changes are written to the store. Reads go straight to the policy.
pub struct PersistentPolicy {
    policy: Policy,
    /// What the policy was built from, kept for what the policy does not model: contacts.
    definitions: Definitions,
    store: Arc<Store>,
    /// The audit trail's counts, which the proxies and the API add to.
    audit: Arc<crate::audit::Audit>,
}

impl Deref for PersistentPolicy {
    type Target = Policy;

    fn deref(&self) -> &Policy {
        &self.policy
    }
}

impl PersistentPolicy {
    pub fn new(policy: Policy, definitions: Definitions, store: Arc<Store>) -> Self {
        Self {
            policy,
            definitions,
            audit: Arc::new(crate::audit::Audit::new(store.clone())),
            store,
        }
    }

    /// The audit trail's counts.
    pub fn audit(&self) -> &Arc<crate::audit::Audit> {
        &self.audit
    }

    /// The policy as the store describes it, with every recorded request put back.
    pub fn load(store: Arc<Store>, limits: RequestLimits) -> Result<Self, LoadError> {
        let definitions = store.definitions()?;
        let requests = store.requests()?;
        let policy = build(&definitions, limits, requests);
        info!(
            permission_sets = definitions.permission_sets.len(),
            environments = definitions.environments.len(),
            requests = policy.requests().count(),
            "state loaded from the store"
        );
        Ok(Self::new(policy, definitions, store))
    }

    pub fn store(&self) -> &Arc<Store> {
        &self.store
    }

    pub fn definitions(&self) -> &Definitions {
        &self.definitions
    }

    /// Where `user` is reached on `channel`, as in `slack` → `U0…`.
    pub fn contact(&self, user: &UserId, channel: &str) -> Option<&str> {
        self.definitions
            .contacts
            .get(user)?
            .get(channel)
            .map(String::as_str)
    }

    /// The user known as `external_id` on `channel`.
    pub fn user_by_contact(&self, channel: &str, external_id: &str) -> Option<&UserId> {
        self.definitions
            .contacts
            .iter()
            .find(|(_, contacts)| contacts.get(channel).is_some_and(|id| id == external_id))
            .map(|(user, _)| user)
    }

    /// Replaces every definition: the new set is validated and stored first, then the policy
    /// is rebuilt around it with the requests carried over. A store failure changes nothing.
    pub fn replace_definitions(
        &mut self,
        definitions: Definitions,
        via: Via,
        actor: Option<&UserId>,
    ) -> Result<(), WriteError> {
        definitions.policy()?;
        definitions.check_scopes()?;
        definitions.check_mcp_servers()?;
        self.store.replace_definitions(&definitions)?;
        crate::definitions::log_set_changes(
            &self.definitions.permission_sets,
            &definitions.permission_sets,
        );
        record_definitions(
            &self.store,
            &self.definitions,
            &definitions,
            via,
            actor,
            Timestamp::now(),
        );
        let requests = self.policy.requests().cloned().collect();
        self.policy = build(&definitions, self.policy.request_limits(), requests);
        self.definitions = definitions;
        info!(
            permission_sets = self.definitions.permission_sets.len(),
            environments = self.definitions.environments.len(),
            "definitions replaced"
        );
        Ok(())
    }

    /// Records the request `id` as it now stands, at `now`, and through what it got there.
    fn record(&self, id: &RequestId, now: Timestamp, via: Via) -> Result<(), WriteError> {
        let request = self
            .policy
            .request(id)
            .expect("recorded right after a change");
        self.store
            .record_request_via(request, now, Some(via))
            .map_err(|e| {
                error!(request = %id, error = %e, "could not save the request");
                WriteError::Store(e)
            })
    }

    /// Takes a request from an environment.
    pub fn submit_request(&mut self, request: PermissionRequest) -> Result<(), WriteError> {
        let (id, at) = (request.id.clone(), request.requested_at);
        self.policy.submit_request(request)?;
        self.record(&id, at, Via::Environment)
    }

    /// Approves a request, as `by` through `via`.
    pub fn approve_request(
        &mut self,
        id: &RequestId,
        by: &UserId,
        at: Timestamp,
        expires_at: Option<Timestamp>,
        via: Via,
    ) -> Result<(), WriteError> {
        self.policy.approve_request(id, by, at, expires_at)?;
        self.record(id, at, via)
    }

    pub fn deny_request(
        &mut self,
        id: &RequestId,
        by: &UserId,
        at: Timestamp,
        reason: Option<String>,
        via: Via,
    ) -> Result<(), WriteError> {
        self.policy.deny_request(id, by, at, reason)?;
        self.record(id, at, via)
    }

    pub fn revoke_request(
        &mut self,
        id: &RequestId,
        by: &UserId,
        at: Timestamp,
        via: Via,
    ) -> Result<(), WriteError> {
        self.policy.revoke_request(id, by, at)?;
        self.record(id, at, via)
    }

    /// Expires every overdue request; all of them expire in memory even when recording one
    /// of them fails, in which case the first failure is returned with the ids.
    pub fn expire_overdue_requests(
        &mut self,
        now: Timestamp,
    ) -> (Vec<RequestId>, Result<(), WriteError>) {
        let expired = self.policy.expire_overdue_requests(now);
        let mut outcome = Ok(());
        for id in &expired {
            if let Err(error) = self.record(id, now, Via::System)
                && outcome.is_ok()
            {
                outcome = Err(error);
            }
        }
        (expired, outcome)
    }
}

/// Puts an application of the definitions on the audit trail: how many of what, and what
/// each kept set gained or lost. A store failure is logged; the definitions stand.
pub fn record_definitions(
    store: &Store,
    before: &Definitions,
    after: &Definitions,
    via: Via,
    actor: Option<&UserId>,
    now: Timestamp,
) {
    let changes: Vec<serde_json::Value> =
        crate::definitions::set_changes(&before.permission_sets, &after.permission_sets)
            .into_iter()
            .map(|change| {
                serde_json::json!({
                    "set": change.set,
                    "added": change.added,
                    "removed": change.removed,
                })
            })
            .collect();
    let mut event = AuditEvent::new("definitions.applied", now).via(via);
    if let Some(actor) = actor {
        event = event.actor(actor);
    }
    let event = event.detail(serde_json::json!({
        "permission_sets": after.permission_sets.len(),
        "principals": after.attachments.len(),
        "environments": after.environments.len(),
        "changes": changes,
    }));
    if let Err(error) = store.record_audit(&event) {
        error!(%error, "could not put the definitions' application on the audit trail");
    }
}

/// A policy from `definitions` with `requests` put back. `definitions` must have been
/// validated with [`Definitions::policy`]; requests that no longer fit are kept as history.
fn build(
    definitions: &Definitions,
    limits: RequestLimits,
    requests: Vec<PermissionRequest>,
) -> Policy {
    let mut policy = definitions
        .policy()
        .expect("definitions were validated before they were stored");
    policy.set_request_limits(limits);
    for request in requests {
        if policy.environment(&request.environment).is_none() {
            warn!(request = %request.id, environment = %request.environment, "request refers to an environment that no longer exists");
        }
        if let Err(error) = policy.restore_request(request) {
            warn!(%error, "could not restore a request");
        }
    }
    policy
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use jiff::SignedDuration;
    use mondenkind_core::{
        Attachment, DomainMatcher, DomainName, EnvironmentId, IsolatedEnvironment, Permission,
        PermissionSet, PermissionSetId, Principal, RequestLimits, RequestState, RequestedItem,
    };

    use super::*;

    fn alice() -> UserId {
        UserId::new("alice").unwrap()
    }

    fn at(value: &str) -> Timestamp {
        value.parse().unwrap()
    }

    /// alice owns `dev` and may request `prod`.
    fn policy() -> Policy {
        let prod = PermissionSet::new(
            PermissionSetId::new("prod").unwrap(),
            vec![Permission::domain(DomainMatcher::Suffix(
                DomainName::parse("prod.example.net").unwrap(),
            ))],
        );
        let dev =
            IsolatedEnvironment::new(EnvironmentId::new("dev").unwrap(), Principal::User(alice()));
        let mut policy = Policy::new(
            vec![prod],
            BTreeMap::from([(
                Principal::User(alice()),
                Attachment {
                    granted: Vec::new(),
                    requestable: vec![PermissionSetId::new("prod").unwrap()],
                },
            )]),
            vec![dev],
        )
        .unwrap();
        policy.set_request_limits(RequestLimits {
            pending_timeout: SignedDuration::from_mins(10),
            default_max_duration: None,
        });
        policy
    }

    fn request(id: &str, requested_at: Timestamp) -> PermissionRequest {
        PermissionRequest::new(
            RequestId::new(id).unwrap(),
            EnvironmentId::new("dev").unwrap(),
            vec![RequestedItem::Set(PermissionSetId::new("prod").unwrap())],
            "deploy",
            None,
            requested_at,
        )
        .unwrap()
    }

    #[test]
    fn every_change_is_recorded_and_comes_back_from_the_store() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let mut persistent = PersistentPolicy::new(policy(), Definitions::default(), store.clone());
        persistent
            .submit_request(request("r1", at("2026-11-06T10:00:00Z")))
            .unwrap();
        persistent
            .approve_request(
                &RequestId::new("r1").unwrap(),
                &alice(),
                at("2026-11-06T10:01:00Z"),
                None,
                Via::Slack,
            )
            .unwrap();
        persistent
            .submit_request(request("r2", at("2026-11-06T10:02:00Z")))
            .unwrap();
        let (expired, outcome) = persistent.expire_overdue_requests(at("2026-11-06T10:20:00Z"));
        outcome.unwrap();
        assert_eq!(expired, vec![RequestId::new("r2").unwrap()]);

        // A fresh policy restored from the same store sees the same requests.
        let mut restored = policy();
        for request in store.requests().unwrap() {
            restored.restore_request(request).unwrap();
        }
        let states: Vec<_> = restored
            .requests()
            .map(|r| {
                (
                    r.id.to_string(),
                    matches!(r.state, RequestState::Approved { .. }),
                    matches!(r.state, RequestState::Expired),
                )
            })
            .collect();
        assert_eq!(
            states,
            vec![
                ("r1".to_owned(), true, false),
                ("r2".to_owned(), false, true)
            ]
        );
        let history: Vec<_> = store
            .events(&RequestId::new("r1").unwrap())
            .unwrap()
            .into_iter()
            .map(|e| e.kind)
            .collect();
        assert_eq!(history, vec!["submitted", "approved"]);
    }

    #[test]
    fn a_refused_change_records_nothing() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let mut persistent = PersistentPolicy::new(policy(), Definitions::default(), store.clone());
        let error = persistent
            .approve_request(
                &RequestId::new("nope").unwrap(),
                &alice(),
                at("2026-11-06T10:01:00Z"),
                None,
                Via::Slack,
            )
            .unwrap_err();
        assert!(matches!(
            error,
            WriteError::Policy(PolicyError::UnknownRequest(_))
        ));
        assert!(store.requests().unwrap().is_empty());
    }

    /// The definitions behind [`policy`], with a Slack contact for alice.
    fn definitions() -> Definitions {
        let mut definitions = Definitions {
            permission_sets: vec![PermissionSet::new(
                PermissionSetId::new("prod").unwrap(),
                vec![Permission::domain(DomainMatcher::Suffix(
                    DomainName::parse("prod.example.net").unwrap(),
                ))],
            )],
            attachments: BTreeMap::from([(
                Principal::User(alice()),
                Attachment {
                    granted: Vec::new(),
                    requestable: vec![PermissionSetId::new("prod").unwrap()],
                },
            )]),
            environments: vec![IsolatedEnvironment::new(
                EnvironmentId::new("dev").unwrap(),
                Principal::User(alice()),
            )],
            contacts: BTreeMap::new(),
            mcp_servers: BTreeMap::new(),
            members: BTreeMap::new(),
            nodes: BTreeMap::new(),
            kubernetes_namespaces: BTreeMap::new(),
            secrets: BTreeMap::new(),
        };
        definitions.contacts.insert(
            alice(),
            BTreeMap::from([("slack".to_owned(), "U0ALICE".to_owned())]),
        );
        definitions
    }

    #[test]
    fn contacts_are_looked_up_both_ways() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let persistent = PersistentPolicy::new(policy(), definitions(), store);
        assert_eq!(persistent.contact(&alice(), "slack"), Some("U0ALICE"));
        assert_eq!(persistent.contact(&alice(), "matrix"), None);
        assert_eq!(
            persistent.user_by_contact("slack", "U0ALICE"),
            Some(&alice())
        );
        assert_eq!(persistent.user_by_contact("slack", "U0BOB"), None);
        assert_eq!(persistent.user_by_contact("matrix", "U0ALICE"), None);
    }

    #[test]
    fn replacing_definitions_rebuilds_the_policy_and_keeps_requests() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let mut persistent = PersistentPolicy::new(policy(), definitions(), store.clone());
        persistent
            .submit_request(request("r1", at("2026-11-06T10:00:00Z")))
            .unwrap();

        // Inconsistent definitions change nothing, in memory or in the store.
        let mut broken = definitions();
        broken.permission_sets.clear();
        let error = persistent
            .replace_definitions(broken, Via::AdminApi, None)
            .unwrap_err();
        assert!(matches!(error, WriteError::Policy(_)), "{error}");
        assert_eq!(persistent.contact(&alice(), "slack"), Some("U0ALICE"));
        assert!(store.definitions().unwrap().environments.is_empty());

        // New definitions: alice moves to Matrix, `dev` gets an address, `dev2` appears.
        let mut next = definitions();
        next.contacts.insert(
            alice(),
            BTreeMap::from([("matrix".to_owned(), "@alice:example.org".to_owned())]),
        );
        next.environments[0]
            .addresses
            .insert("10.0.0.5/32".parse().unwrap());
        next.environments.push(IsolatedEnvironment::new(
            EnvironmentId::new("dev2").unwrap(),
            Principal::User(alice()),
        ));
        persistent
            .replace_definitions(next, Via::AdminApi, None)
            .unwrap();

        assert_eq!(persistent.contact(&alice(), "slack"), None);
        assert_eq!(
            persistent.contact(&alice(), "matrix"),
            Some("@alice:example.org")
        );
        assert!(persistent.identify("10.0.0.5".parse().unwrap()).is_some());
        assert!(
            persistent
                .environment(&EnvironmentId::new("dev2").unwrap())
                .is_some()
        );
        assert_eq!(persistent.requests().count(), 1);
        assert_eq!(persistent.request_limits(), policy().request_limits());
        assert_eq!(store.definitions().unwrap().environments.len(), 2);

        // Loading from the store gives the same picture.
        let loaded = PersistentPolicy::load(store, policy().request_limits()).unwrap();
        assert_eq!(loaded.requests().count(), 1);
        assert_eq!(
            loaded.contact(&alice(), "matrix"),
            Some("@alice:example.org")
        );
    }

    #[test]
    fn reads_see_the_policy() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let shared = share(PersistentPolicy::new(
            policy(),
            Definitions::default(),
            store,
        ));
        assert!(
            read(&shared)
                .environment(&EnvironmentId::new("dev").unwrap())
                .is_some()
        );
        write(&shared)
            .submit_request(request("r1", at("2026-11-06T10:00:00Z")))
            .unwrap();
        assert_eq!(read(&shared).requests().count(), 1);
    }
}
