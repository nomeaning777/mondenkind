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
use mondenkind_core::{PermissionRequest, Policy, PolicyError, RequestId, UserId};
use mondenkind_store::{Store, StoreError};
use tracing::error;

/// Shared, updatable policy. Approvals change it while the components keep reading it.
pub type SharedPolicy = Arc<RwLock<PersistentPolicy>>;

/// Wraps `policy` for sharing, recording changes in `store`.
pub fn shared(policy: Policy, store: Arc<Store>) -> SharedPolicy {
    Arc::new(RwLock::new(PersistentPolicy::new(policy, store)))
}

/// Shares `policy` over a store that lives only for the test.
#[cfg(test)]
pub(crate) fn shared_in_memory(policy: Policy) -> SharedPolicy {
    shared(
        policy,
        Arc::new(Store::open_in_memory().expect("in-memory store")),
    )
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
    /// The change took effect but was not recorded.
    #[error("the change took effect but could not be saved and will be lost on restart: {0}")]
    Store(#[from] StoreError),
}

/// A policy whose changes are written to the store. Reads go straight to the policy.
pub struct PersistentPolicy {
    policy: Policy,
    store: Arc<Store>,
}

impl Deref for PersistentPolicy {
    type Target = Policy;

    fn deref(&self) -> &Policy {
        &self.policy
    }
}

impl PersistentPolicy {
    pub fn new(policy: Policy, store: Arc<Store>) -> Self {
        Self { policy, store }
    }

    pub fn store(&self) -> &Arc<Store> {
        &self.store
    }

    /// Records the request `id` as it now stands, at `now`.
    fn record(&self, id: &RequestId, now: Timestamp) -> Result<(), WriteError> {
        let request = self
            .policy
            .request(id)
            .expect("recorded right after a change");
        self.store.record_request(request, now).map_err(|e| {
            error!(request = %id, error = %e, "could not save the request");
            WriteError::Store(e)
        })
    }

    pub fn submit_request(&mut self, request: PermissionRequest) -> Result<(), WriteError> {
        let (id, at) = (request.id.clone(), request.requested_at);
        self.policy.submit_request(request)?;
        self.record(&id, at)
    }

    pub fn approve_request(
        &mut self,
        id: &RequestId,
        by: &UserId,
        at: Timestamp,
        expires_at: Option<Timestamp>,
    ) -> Result<(), WriteError> {
        self.policy.approve_request(id, by, at, expires_at)?;
        self.record(id, at)
    }

    pub fn deny_request(
        &mut self,
        id: &RequestId,
        by: &UserId,
        at: Timestamp,
        reason: Option<String>,
    ) -> Result<(), WriteError> {
        self.policy.deny_request(id, by, at, reason)?;
        self.record(id, at)
    }

    pub fn revoke_request(
        &mut self,
        id: &RequestId,
        by: &UserId,
        at: Timestamp,
    ) -> Result<(), WriteError> {
        self.policy.revoke_request(id, by, at)?;
        self.record(id, at)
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
            if let Err(error) = self.record(id, now)
                && outcome.is_ok()
            {
                outcome = Err(error);
            }
        }
        (expired, outcome)
    }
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
            vec![Permission::Domain(DomainMatcher::Suffix(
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
        let mut persistent = PersistentPolicy::new(policy(), store.clone());
        persistent
            .submit_request(request("r1", at("2026-11-06T10:00:00Z")))
            .unwrap();
        persistent
            .approve_request(
                &RequestId::new("r1").unwrap(),
                &alice(),
                at("2026-11-06T10:01:00Z"),
                None,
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
        let mut persistent = PersistentPolicy::new(policy(), store.clone());
        let error = persistent
            .approve_request(
                &RequestId::new("nope").unwrap(),
                &alice(),
                at("2026-11-06T10:01:00Z"),
                None,
            )
            .unwrap_err();
        assert!(matches!(
            error,
            WriteError::Policy(PolicyError::UnknownRequest(_))
        ));
        assert!(store.requests().unwrap().is_empty());
    }

    #[test]
    fn reads_see_the_policy() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let shared = shared(policy(), store);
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
