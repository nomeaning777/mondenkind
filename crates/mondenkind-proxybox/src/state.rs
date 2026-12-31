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
use mondenkind_core::SecretRef;
use mondenkind_core::{
    BastionAddress, GroupId, IsolatedEnvironment, PermissionRequest, Policy, PolicyError,
    Principal, RequestId, RequestLimits, RequestState, SecretName, TEMPORARY_SECRET_PREFIX, UserId,
};
use mondenkind_store::{
    AuditEvent, Definitions, OwnedSecret, SecretKind, SecretSource, SecretSpec, Store, StoreError,
    TemporarySecret, Via,
};
use tokio::sync::watch;
use tracing::{debug, error, info, warn};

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
    /// An owner's secret would take a name the definitions give that owner; nothing happened.
    #[error("{owner} has a secret {name} in the definitions; choose another name")]
    Declared {
        owner: mondenkind_core::Principal,
        name: mondenkind_core::SecretName,
    },
    /// An owner's secret would replace a key ProxyBox made, which exists nowhere else;
    /// nothing happened.
    #[error(
        "{owner} keeps the SSH key {name}, which a new value would destroy: whatever holds its public half would be locked out. Remove it first (mondenkind user secret rm) or choose another name"
    )]
    KeepsKey {
        owner: mondenkind_core::Principal,
        name: mondenkind_core::SecretName,
    },
    /// A permission set narrows a secret beyond its definition; nothing happened.
    #[error(transparent)]
    Scope(#[from] Box<mondenkind_store::ScopeProblem>),
    /// A permission set names an MCP server that is not declared; nothing happened.
    #[error(transparent)]
    McpServer(#[from] mondenkind_store::UnknownMcpServer),
    /// A permission set gives as a variable a secret that is not handed out; nothing
    /// happened.
    #[error(transparent)]
    Variable(#[from] Box<mondenkind_store::UnreadableVariable>),
    /// An owner's secret would take a name that is a temporary secret's; nothing happened.
    #[error(
        "{name}: a name beginning with {TEMPORARY_SECRET_PREFIX} is a temporary secret's, which an environment declares and its owner fills in (mondenkind user secret fill)"
    )]
    Reserved { name: SecretName },
    /// The change took effect but was not recorded.
    #[error("the change took effect but could not be saved and will be lost on restart: {0}")]
    Store(#[from] StoreError),
    /// The change could not be recorded, and was not made.
    #[error("nothing changed: it could not be saved: {0}")]
    NotSaved(StoreError),
}

/// Why the value of a temporary secret was forgotten, as the audit trail says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Forgotten {
    /// The request that brought it expired.
    Expired,
    /// The request was revoked; or, for the owner, the secret removed.
    Revoked,
    /// The environment gave the request back.
    Released,
    /// The environment is gone, or is another owner's now.
    EnvironmentGone,
}

impl Forgotten {
    pub fn as_str(self) -> &'static str {
        match self {
            Forgotten::Expired => "expired",
            Forgotten::Revoked => "revoked",
            Forgotten::Released => "released",
            Forgotten::EnvironmentGone => "environment-gone",
        }
    }
}

/// A policy whose changes are written to the store. Reads go straight to the policy.
pub struct PersistentPolicy {
    policy: Policy,
    /// What the policy was built from, kept for what the policy does not model: contacts.
    /// The definitions as applied, with the secrets owners stored added.
    definitions: Definitions,
    /// The definitions as applied, without the owners' secrets.
    applied: Definitions,
    store: Arc<Store>,
    /// The audit trail's counts, which the proxies and the API add to.
    audit: Arc<crate::audit::Audit>,
    /// The values of the secrets that are supplied when a request wants them.
    supplies: Arc<crate::supplies::Supplies>,
    /// Tells whoever waits for it that what the policy gives changed
    /// ([`PersistentPolicy::changes`]), with the generation it is now.
    changes: watch::Sender<u64>,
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
            applied: definitions.clone(),
            definitions,
            audit: Arc::new(crate::audit::Audit::new(store.clone())),
            supplies: Arc::default(),
            store,
            changes: watch::Sender::new(0),
        }
    }

    /// The audit trail's counts.
    pub fn audit(&self) -> &Arc<crate::audit::Audit> {
        &self.audit
    }

    /// The secrets that are supplied when a request wants them. They are asked for and waited
    /// for without the policy's lock: take this out from under it first.
    pub fn supplies(&self) -> &Arc<crate::supplies::Supplies> {
        &self.supplies
    }

    /// For whoever keeps something outside ProxyBox as the policy says, to know when to
    /// look at the policy again: it is told whenever what the environments hold may have
    /// changed otherwise than by time passing. That is when the definitions are replaced,
    /// when a request is approved, and when an approval is revoked.
    ///
    /// Nothing is told when a request is made, is denied, or runs out unanswered: none of
    /// that gives or takes anything. An approval that runs out is no change here at all:
    /// what it gave was given with its end. And an owner who stores a secret or removes
    /// one changes what a permission can hand out, not which permissions an environment
    /// holds.
    ///
    /// What is told is there to be waited for ([`watch::Receiver::changed`]). Changes that
    /// come while nobody waits are one change to whoever waits next. It carries the policy's
    /// generation: how many times it was told since ProxyBox started. Whoever reads it with
    /// the policy, under the same lock, knows later by it whether anything was told since,
    /// though nobody was waiting then.
    pub fn changes(&self) -> watch::Receiver<u64> {
        self.changes.subscribe()
    }

    /// Tells that what the policy gives may have changed.
    fn changed(&self) {
        self.changes
            .send_modify(|generation| *generation = generation.wrapping_add(1));
    }

    /// The policy as the store describes it, with every recorded request put back.
    pub fn load(store: Arc<Store>, limits: RequestLimits) -> Result<Self, LoadError> {
        let applied = store.definitions()?;
        let owned = store.owned_secrets()?;
        let definitions = with_owned(&applied, &owned);
        let requests = store.requests()?;
        let policy = build(&definitions, limits, None, requests, None);
        info!(
            permission_sets = definitions.permission_sets.len(),
            environments = definitions.environments.len(),
            owned_secrets = owned.len(),
            requests = policy.requests().count(),
            "state loaded from the store"
        );
        let mut loaded = Self::new(policy, definitions, store);
        loaded.applied = applied;
        // What ended while ProxyBox was not running, or since a definitions file was applied
        // without it, goes now; the rest is put beside the owners' secrets.
        loaded.forget_ended_temporary_secrets(Timestamp::now());
        Ok(loaded)
    }

    /// Tells the policy where the Warpgate bastion takes logins, as ProxyBox's
    /// configuration has it, or that there is none ([`Policy::set_bastion`]): an
    /// environment that holds a role there then reaches it. Told when ProxyBox starts, it
    /// stays told however the definitions change, as the limits on requests do.
    pub fn set_bastion(&mut self, bastion: Option<BastionAddress>) {
        self.policy.set_bastion(bastion);
    }

    /// Whether the definitions declare `owner`'s secret `name`, which no owner may then store.
    pub fn declares(
        &self,
        owner: &mondenkind_core::Principal,
        name: &mondenkind_core::SecretName,
    ) -> bool {
        self.applied.secret(owner, name).is_some()
    }

    /// Stores a secret its owner gave (its value sealed already), as `secret.updated_by`,
    /// and rebuilds the policy with it. A name the definitions declare for that owner is the
    /// definitions', and refused.
    pub fn put_owned_secret(&mut self, secret: OwnedSecret) -> Result<(), WriteError> {
        if secret.name.is_temporary() {
            return Err(WriteError::Reserved {
                name: secret.name.clone(),
            });
        }
        if self.applied.secret(&secret.owner, &secret.name).is_some() {
            return Err(WriteError::Declared {
                owner: secret.owner.clone(),
                name: secret.name.clone(),
            });
        }
        let mut owned = self.store.owned_secrets()?;
        // Whoever stores under the name, and whatever they store: a made key is only removed.
        if owned
            .iter()
            .any(|o| o.owner == secret.owner && o.name == secret.name && o.spec.kind.is_generated())
        {
            return Err(WriteError::KeepsKey {
                owner: secret.owner.clone(),
                name: secret.name.clone(),
            });
        }
        owned.retain(|o| !(o.owner == secret.owner && o.name == secret.name));
        owned.push(secret.clone());
        let definitions = with_owned(&self.applied, &owned);
        definitions.check_scopes()?;
        self.store.put_owned_secret(&secret)?;
        self.rebuild(definitions);
        let event = AuditEvent::new("secret.stored", secret.updated_at)
            .actor(&secret.updated_by)
            .via(Via::Tailnet)
            .subject(SecretRef::new(secret.owner.clone(), secret.name.clone()))
            .detail(serde_json::json!({
                "kind": secret.spec.kind.name(),
                "readable": secret.spec.readable,
            }));
        if let Err(error) = self.store.record_audit(&event) {
            error!(%error, "could not put a stored secret on the audit trail");
        }
        Ok(())
    }

    /// Replaces the sealed value of `secret`, an owner's secret, while it is still the one
    /// sealed with `old_nonce`; whether it was. Nobody stored anything: ProxyBox replaced a
    /// value of its own making (a sign-in's refresh token, which GitHub rotates), so the
    /// policy is not rebuilt and the trail is not told.
    pub fn renew_owned_secret(
        &mut self,
        secret: &SecretRef,
        old_nonce: &[u8],
        nonce: Vec<u8>,
        sealed: Vec<u8>,
    ) -> Result<bool, WriteError> {
        if !self.store.renew_owned_secret(
            &secret.owner,
            &secret.name,
            old_nonce,
            &nonce,
            &sealed,
        )? {
            return Ok(false);
        }
        if let Some(spec) = self
            .definitions
            .secrets
            .get_mut(&secret.owner)
            .and_then(|secrets| secrets.get_mut(&secret.name))
        {
            spec.source = mondenkind_store::SecretSource::Stored { nonce, sealed };
        }
        Ok(true)
    }

    /// Makes a secret its owner stored one that is not handed out, as `by`; whether it was
    /// readable. Only a new value makes it readable again.
    pub fn conceal_owned_secret(
        &mut self,
        owner: &mondenkind_core::Principal,
        name: &mondenkind_core::SecretName,
        by: &UserId,
        now: Timestamp,
    ) -> Result<bool, WriteError> {
        if !self.store.conceal_owned_secret(owner, name)? {
            return Ok(false);
        }
        let owned = self.store.owned_secrets()?;
        self.rebuild(with_owned(&self.applied, &owned));
        let event = AuditEvent::new("secret.concealed", now)
            .actor(by)
            .via(Via::Tailnet)
            .subject(SecretRef::new(owner.clone(), name.clone()));
        if let Err(error) = self.store.record_audit(&event) {
            error!(%error, "could not put a concealed secret on the audit trail");
        }
        Ok(true)
    }

    /// Forgets a secret its owner stored, as `by`; whether there was one.
    pub fn delete_owned_secret(
        &mut self,
        owner: &mondenkind_core::Principal,
        name: &mondenkind_core::SecretName,
        by: &UserId,
        now: Timestamp,
    ) -> Result<bool, WriteError> {
        if !self.store.delete_owned_secret(owner, name)? {
            return Ok(false);
        }
        let owned = self.store.owned_secrets()?;
        self.rebuild(with_owned(&self.applied, &owned));
        let event = AuditEvent::new("secret.deleted", now)
            .actor(by)
            .via(Via::Tailnet)
            .subject(SecretRef::new(owner.clone(), name.clone()));
        if let Err(error) = self.store.record_audit(&event) {
            error!(%error, "could not put a deleted secret on the audit trail");
        }
        Ok(true)
    }

    /// The policy from `definitions` (the applied ones with the owners' secrets), the
    /// requests carried over, and with them what no definition says: the limits on
    /// requests, and where the bastion is.
    fn rebuild(&mut self, definitions: Definitions) {
        let requests = self.policy.requests().cloned().collect();
        let (limits, bastion) = (self.policy.request_limits(), self.policy.bastion().cloned());
        let policy = build(&definitions, limits, bastion, requests, Some(&self.policy));
        self.policy = policy;
        self.definitions = definitions;
        self.refresh_temporary_secrets();
    }

    /// Puts the values of the temporary secrets the store keeps beside the owners' secrets,
    /// and takes away the ones it no longer keeps. They are not declared to the policy,
    /// which knows them by the requests that bring them, and they are looked up as any
    /// other secret (`secret list`, `get`, `exec`, injection).
    ///
    /// Only the values of requests in force are put there ([`Policy::in_force`]), which is
    /// not the same as holding the name. An approval whose environment is gone keeps its name
    /// until it expires but is not in force, and its value is deleted when the definitions are
    /// applied. A request that ended frees its name at once, and its value is not deleted
    /// until the next sweep; it is not put there meanwhile, so the owner's secret of that name
    /// is the value of the one request in force that has it, and never an old one.
    fn refresh_temporary_secrets(&mut self) {
        let kept = match self.store.temporary_secrets() {
            Ok(kept) => kept,
            Err(error) => {
                error!(%error, "could not read the temporary secrets; none is used until they are read");
                Vec::new()
            }
        };
        for secrets in self.definitions.secrets.values_mut() {
            secrets.retain(|name, _| !name.is_temporary());
        }
        let now = Timestamp::now();
        for secret in kept {
            let Some(request) = self.policy.request(&secret.request) else {
                continue;
            };
            if !self.policy.in_force(request, now) {
                continue;
            }
            let (Some(secret_ref), Some(declared)) = (
                temporary_ref(&self.policy, request),
                request.temporary_secret(),
            ) else {
                continue;
            };
            self.definitions
                .secrets
                .entry(secret_ref.owner)
                .or_default()
                .insert(
                    secret_ref.name,
                    SecretSpec {
                        kind: SecretKind::Opaque,
                        source: SecretSource::Stored {
                            nonce: secret.nonce,
                            sealed: secret.sealed,
                        },
                        description: String::new(),
                        readable: declared.readable,
                    },
                );
        }
    }

    /// Approves request `id`, which declares a temporary secret, as `by` gives its value
    /// through `via`, to last until `expires_at`. The value comes sealed already, for the
    /// secret it is ([`temporary_ref`]). The approval and the value are recorded together:
    /// when they cannot be, neither is made.
    pub fn fill_temporary_secret(
        &mut self,
        id: &RequestId,
        by: &UserId,
        at: Timestamp,
        expires_at: Timestamp,
        (nonce, sealed): (Vec<u8>, Vec<u8>),
        via: Via,
    ) -> Result<(), WriteError> {
        let before = self.policy.clone();
        self.policy
            .approve_with_value(id, by, at, Some(expires_at))?;
        let request = self.policy.request(id).expect("approved just now");
        let secret = TemporarySecret {
            request: id.clone(),
            nonce,
            sealed,
            filled_at: at,
            filled_by: by.clone(),
        };
        if let Err(error) = self
            .store
            .fill_temporary_secret(request, at, Some(via), &secret)
        {
            error!(request = %id, %error, "could not keep a temporary secret; the request stays pending");
            self.policy = before;
            return Err(WriteError::NotSaved(error));
        }
        let request = request.clone();
        self.refresh_temporary_secrets();
        self.changed();
        let declared = request.temporary_secret().expect("approved with a value");
        let mut event = AuditEvent::new("secret.stored", at)
            .actor(by)
            .via(via)
            .environment(&request.environment)
            .detail(serde_json::json!({
                "request": request.id.as_str(),
                "kind": "opaque",
                "temporary": true,
                "readable": declared.readable,
                "inject": declared.inject.iter().map(ToString::to_string).collect::<Vec<_>>(),
                "expires_at": expires_at,
            }));
        if let Some(secret) = temporary_ref(&self.policy, &request) {
            event = event.subject(secret);
        }
        if let Err(error) = self.store.record_audit(&event) {
            error!(%error, "could not put a temporary secret on the audit trail");
        }
        Ok(())
    }

    /// Gives back, for `environment`, the request in force that brought its temporary
    /// secret `name`, and forgets the value with it. The request given back; none when no
    /// request of the environment's in force declares such a secret.
    pub fn release_temporary_secret(
        &mut self,
        environment: &IsolatedEnvironment,
        name: &SecretName,
        at: Timestamp,
    ) -> Result<Option<RequestId>, WriteError> {
        let Some(id) = self
            .policy
            .requests_of(environment)
            .find(|request| {
                request
                    .temporary_secret()
                    .is_some_and(|declared| declared.secret == name)
                    && self.policy.in_force(request, at)
            })
            .map(|request| request.id.clone())
        else {
            return Ok(None);
        };
        self.release_request(&id, environment, at)?;
        Ok(Some(id))
    }

    /// Gives back request `id`, approved and in force, for `environment`, which made it; its
    /// grants stop applying at once, and the value of a temporary secret it declares is
    /// forgotten in the same write. Recorded as through the environment.
    pub fn release_request(
        &mut self,
        id: &RequestId,
        environment: &IsolatedEnvironment,
        at: Timestamp,
    ) -> Result<(), WriteError> {
        self.policy.release_request(id, &environment.id, at)?;
        self.changed();
        if self
            .policy
            .request(id)
            .is_some_and(|request| request.temporary_secret().is_some())
        {
            return self.record_ending(id, at, Via::Environment, Forgotten::Released, None);
        }
        self.record(id, at, Via::Environment)
    }

    /// The request in force at `now` that brought `owner`'s temporary secret `name`, if any.
    pub fn temporary_secret_request(
        &self,
        owner: &Principal,
        name: &SecretName,
        now: Timestamp,
    ) -> Option<&PermissionRequest> {
        self.policy.requests().find(|request| {
            request
                .temporary_secret()
                .is_some_and(|declared| declared.secret == name)
                && temporary_ref(&self.policy, request).is_some_and(|secret| secret.owner == *owner)
                && self.policy.in_force(request, now)
        })
    }

    /// Forgets the values of the temporary secrets whose requests are not in force at `now`:
    /// expired, or for an environment that is gone or someone else's now; or revoked or
    /// given back where forgetting it then failed. Each is put on the audit trail. The
    /// requests whose values went.
    pub fn forget_ended_temporary_secrets(&mut self, now: Timestamp) -> Vec<RequestId> {
        let kept = match self.store.temporary_secrets() {
            Ok(kept) => kept,
            Err(error) => {
                error!(%error, "could not read the temporary secrets to forget the ones that ended");
                return Vec::new();
            }
        };
        let mut forgotten = Vec::new();
        for secret in kept {
            let Some(reason) = self.why_ended(&secret.request, now) else {
                continue;
            };
            match self.store.delete_temporary_secret(&secret.request) {
                Ok(_) => {
                    info!(request = %secret.request, reason = reason.as_str(), "temporary secret forgotten");
                    self.audit_forgotten(&secret.request, reason, None, Via::System, now);
                    forgotten.push(secret.request);
                }
                Err(error) => {
                    error!(request = %secret.request, %error, "could not forget a temporary secret that ended");
                }
            }
        }
        self.refresh_temporary_secrets();
        forgotten
    }

    /// Why the value of `id`'s temporary secret is no longer to be kept at `now`, if it is
    /// not.
    fn why_ended(&self, id: &RequestId, now: Timestamp) -> Option<Forgotten> {
        // The store keeps no value without its request, and every request is put back.
        let Some(request) = self.policy.request(id) else {
            return Some(Forgotten::EnvironmentGone);
        };
        let ended = match &request.state {
            RequestState::Approved { expires_at, .. } => expires_at
                .is_some_and(|end| end <= now)
                .then_some(Forgotten::Expired),
            RequestState::Released { .. } => Some(Forgotten::Released),
            RequestState::Expired => Some(Forgotten::Expired),
            RequestState::Pending | RequestState::Denied { .. } | RequestState::Revoked { .. } => {
                Some(Forgotten::Revoked)
            }
        };
        ended
            .or_else(|| (!self.policy.in_force(request, now)).then_some(Forgotten::EnvironmentGone))
    }

    /// Records the request `id` as it now stands, out of force, and forgets its temporary
    /// secret's value in the same write. A value that could not be forgotten then goes with
    /// the next sweep.
    fn record_ending(
        &mut self,
        id: &RequestId,
        at: Timestamp,
        via: Via,
        reason: Forgotten,
        actor: Option<&UserId>,
    ) -> Result<(), WriteError> {
        let request = self
            .policy
            .request(id)
            .expect("recorded right after a change");
        let forgot = self
            .store
            .record_request_forgetting_secret(request, at, Some(via))
            .map_err(|e| {
                error!(request = %id, error = %e, "could not save the request");
                WriteError::Store(e)
            });
        self.refresh_temporary_secrets();
        if forgot? {
            self.audit_forgotten(id, reason, actor, via, at);
        }
        Ok(())
    }

    /// Puts the forgetting of `id`'s temporary secret on the audit trail.
    fn audit_forgotten(
        &self,
        id: &RequestId,
        reason: Forgotten,
        actor: Option<&UserId>,
        via: Via,
        at: Timestamp,
    ) {
        let mut event = AuditEvent::new("secret.deleted", at)
            .via(via)
            .detail(serde_json::json!({
                "request": id.as_str(),
                "reason": reason.as_str(),
            }));
        if let Some(actor) = actor {
            event = event.actor(actor);
        }
        if let Some(request) = self.policy.request(id) {
            event = event.environment(&request.environment);
            if let Some(secret) = temporary_ref(&self.policy, request) {
                event = event.subject(secret);
            }
        }
        if let Err(error) = self.store.record_audit(&event) {
            error!(%error, "could not put a forgotten temporary secret on the audit trail");
        }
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

    /// Where requests from `group`'s environments are posted on `channel`, as in `slack` →
    /// `C0…`, if the definitions name a place. A place is nobody: [`Self::user_by_contact`]
    /// does not look here.
    pub fn group_contact(&self, group: &GroupId, channel: &str) -> Option<&str> {
        self.definitions
            .group_contacts
            .get(group)?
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
        let owned = self.store.owned_secrets()?;
        let merged = with_owned(&definitions, &owned);
        merged.policy()?;
        merged.check_scopes()?;
        merged.check_mcp_servers()?;
        merged.check_variables()?;
        self.store.replace_definitions(&definitions)?;
        crate::definitions::log_set_changes(
            &self.applied.permission_sets,
            &definitions.permission_sets,
        );
        record_definitions(
            &self.store,
            &self.applied,
            &definitions,
            via,
            actor,
            Timestamp::now(),
        );
        self.applied = definitions;
        self.rebuild(merged);
        self.supplies.forget();
        // The values of environments that are gone, or another owner's now, go with them.
        self.forget_ended_temporary_secrets(Timestamp::now());
        self.changed();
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
        // Before it is recorded: the approval stands in memory whatever becomes of that.
        self.changed();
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
        self.changed();
        if self
            .policy
            .request(id)
            .is_some_and(|request| request.temporary_secret().is_some())
        {
            return self.record_ending(id, at, via, Forgotten::Revoked, Some(by));
        }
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

/// `applied` with the secrets owners stored, each where the definitions declare none of that
/// name for that owner (the definitions' own come first).
pub fn with_owned(applied: &Definitions, owned: &[OwnedSecret]) -> Definitions {
    let mut definitions = applied.clone();
    for secret in owned {
        definitions
            .secrets
            .entry(secret.owner.clone())
            .or_default()
            .entry(secret.name.clone())
            .or_insert_with(|| secret.spec.clone());
    }
    definitions
}

/// The temporary secret `request` declares, as the secret it is: the owner's of the
/// environment it was made from, under the name it declares. None for a request that
/// declares none, or whose owner is not known.
pub fn temporary_ref(policy: &Policy, request: &PermissionRequest) -> Option<SecretRef> {
    let declared = request.temporary_secret()?;
    let owner = request.owner.clone().or_else(|| {
        policy
            .environment(&request.environment)
            .map(|environment| environment.owner.clone())
    })?;
    Some(SecretRef::new(owner, declared.secret.clone()))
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
        // Which request rules there are, and what each does: whether one began to enforce
        // is to be seen here.
        "request_rules": after
            .request_rules
            .iter()
            .map(|rule| serde_json::json!({ "name": rule.name.as_str(), "mode": rule.mode.as_str() }))
            .collect::<Vec<_>>(),
    }));
    if let Err(error) = store.record_audit(&event) {
        error!(%error, "could not put the definitions' application on the audit trail");
    }
}

/// A policy from `definitions` with `requests` put back, and told what the configuration
/// says: the limits on requests, and where the bastion is. `definitions` must have been
/// validated with [`Definitions::policy`]; requests that no longer fit are kept as history.
/// `previous` is the policy this one replaces, or `None` when the store is being loaded.
fn build(
    definitions: &Definitions,
    limits: RequestLimits,
    bastion: Option<BastionAddress>,
    requests: Vec<PermissionRequest>,
    previous: Option<&Policy>,
) -> Policy {
    let mut policy = definitions
        .policy()
        .expect("definitions were validated before they were stored");
    policy.set_request_limits(limits);
    policy.set_bastion(bastion);
    let now = Timestamp::now();
    for request in requests {
        if policy.environment(&request.environment).is_none() {
            if newly_orphaned(&request, previous, now) {
                warn!(request = %request.id, environment = %request.environment, "request refers to an environment that no longer exists");
            } else {
                debug!(request = %request.id, environment = %request.environment, "request refers to an environment that no longer exists");
            }
        }
        if let Err(error) = policy.restore_request(request) {
            warn!(%error, "could not restore a request");
        }
    }
    policy
}

/// Whether a request whose environment is missing is worth a warning: it still waits or
/// still grants, and its environment was there in `previous`, the policy being replaced
/// (when the store is being loaded there is none, and every such request is told once).
/// The requests are kept either way, since an environment may be gone only for a moment;
/// the policy is rebuilt often, and what was told when the environment went, or is only
/// history, is not told again each time.
fn newly_orphaned(request: &PermissionRequest, previous: Option<&Policy>, now: Timestamp) -> bool {
    let live = match &request.state {
        RequestState::Pending => true,
        RequestState::Approved { expires_at, .. } => expires_at.is_none_or(|at| at > now),
        _ => false,
    };
    live && previous.is_none_or(|previous| previous.environment(&request.environment).is_some())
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
                    selectable: Vec::new(),
                },
            )]),
            vec![dev],
        )
        .unwrap();
        policy.set_request_limits(RequestLimits {
            pending_timeout: SignedDuration::from_mins(10),
            default_max_duration: None,
            ..RequestLimits::default()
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
                    selectable: Vec::new(),
                },
            )]),
            environments: vec![IsolatedEnvironment::new(
                EnvironmentId::new("dev").unwrap(),
                Principal::User(alice()),
            )],
            contacts: BTreeMap::new(),
            group_contacts: BTreeMap::new(),
            mcp_servers: BTreeMap::new(),
            members: BTreeMap::new(),
            additional_groups: BTreeMap::new(),
            nodes: BTreeMap::new(),
            kubernetes_namespaces: BTreeMap::new(),
            secrets: BTreeMap::new(),
            egress: BTreeMap::new(),
            request_rules: Vec::new(),
        };
        definitions.contacts.insert(
            alice(),
            BTreeMap::from([("slack".to_owned(), "U0ALICE".to_owned())]),
        );
        definitions
    }

    #[test]
    fn owners_secrets_live_beside_the_definitions_which_keep_their_own_names() {
        use mondenkind_store::{SecretKind, SecretSource, SecretSpec};

        let store = Arc::new(Store::open_in_memory().unwrap());
        let mut applied = definitions();
        applied.secrets.insert(
            Principal::User(alice()),
            BTreeMap::from([(
                mondenkind_core::SecretName::new("declared").unwrap(),
                SecretSpec {
                    kind: SecretKind::Opaque,
                    source: SecretSource::File("/run/secrets/declared".into()),
                    description: String::new(),
                    readable: false,
                },
            )]),
        );
        store.replace_definitions(&applied).unwrap();
        let mut persistent =
            PersistentPolicy::load(store.clone(), RequestLimits::default()).unwrap();
        let owned = |name: &str| OwnedSecret {
            owner: Principal::User(alice()),
            name: mondenkind_core::SecretName::new(name).unwrap(),
            spec: SecretSpec {
                kind: SecretKind::GithubToken,
                source: SecretSource::Stored {
                    nonce: vec![0; 12],
                    sealed: b"sealed".to_vec(),
                },
                description: String::new(),
                readable: false,
            },
            updated_at: at("2026-11-10T12:00:00Z"),
            updated_by: alice(),
        };
        // A name the definitions give the owner stays theirs.
        assert!(matches!(
            persistent.put_owned_secret(owned("declared")),
            Err(WriteError::Declared { .. })
        ));
        persistent.put_owned_secret(owned("mine")).unwrap();
        let mine = mondenkind_core::SecretName::new("mine").unwrap();
        assert!(
            persistent
                .definitions()
                .secret(&Principal::User(alice()), &mine)
                .is_some()
        );
        // Definitions replaced: the owner's secret stays, and is not written among them.
        persistent
            .replace_definitions(definitions(), Via::AdminApi, None)
            .unwrap();
        assert!(
            persistent
                .definitions()
                .secret(&Principal::User(alice()), &mine)
                .is_some()
        );
        assert!(store.definitions().unwrap().secrets.is_empty());
        // Loaded again from the store: still there.
        let reloaded = PersistentPolicy::load(store.clone(), RequestLimits::default()).unwrap();
        assert!(
            reloaded
                .definitions()
                .secret(&Principal::User(alice()), &mine)
                .is_some()
        );
        // Deleted: gone, once.
        assert!(
            persistent
                .delete_owned_secret(
                    &Principal::User(alice()),
                    &mine,
                    &alice(),
                    at("2026-11-10T13:00:00Z")
                )
                .unwrap()
        );
        assert!(
            persistent
                .definitions()
                .secret(&Principal::User(alice()), &mine)
                .is_none()
        );
        assert!(
            !persistent
                .delete_owned_secret(
                    &Principal::User(alice()),
                    &mine,
                    &alice(),
                    at("2026-11-10T13:00:00Z")
                )
                .unwrap()
        );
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
    fn a_groups_place_is_looked_up_and_is_nobody() {
        let store = Arc::new(Store::open_in_memory().unwrap());
        let infra = GroupId::new("infra").unwrap();
        let mut definitions = definitions();
        definitions.group_contacts.insert(
            infra.clone(),
            BTreeMap::from([("slack".to_owned(), "C0INFRA".to_owned())]),
        );
        let persistent = PersistentPolicy::new(policy(), definitions, store);
        assert_eq!(persistent.group_contact(&infra, "slack"), Some("C0INFRA"));
        assert_eq!(persistent.group_contact(&infra, "matrix"), None);
        assert_eq!(
            persistent.group_contact(&GroupId::new("ops").unwrap(), "slack"),
            None
        );
        // Nobody clicks as the channel, and alice is who she was.
        assert_eq!(persistent.user_by_contact("slack", "C0INFRA"), None);
        assert_eq!(
            persistent.user_by_contact("slack", "U0ALICE"),
            Some(&alice())
        );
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
        // And the group infra appears, naming where its requests go.
        let infra = GroupId::new("infra").unwrap();
        next.attachments
            .insert(Principal::Group(infra.clone()), Attachment::default());
        next.group_contacts.insert(
            infra.clone(),
            BTreeMap::from([("slack".to_owned(), "C0INFRA".to_owned())]),
        );
        assert_eq!(persistent.group_contact(&infra, "slack"), None);
        persistent
            .replace_definitions(next, Via::AdminApi, None)
            .unwrap();
        assert_eq!(persistent.group_contact(&infra, "slack"), Some("C0INFRA"));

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
        assert_eq!(loaded.group_contact(&infra, "slack"), Some("C0INFRA"));
    }

    #[test]
    fn where_the_bastion_is_stays_told_however_the_definitions_change() {
        use mondenkind_core::WarpgateRole;

        let store = Arc::new(Store::open_in_memory().unwrap());
        let mut persistent = PersistentPolicy::new(policy(), definitions(), store.clone());
        let dev = EnvironmentId::new("dev").unwrap();
        let host = DomainName::parse("warpgate.example.com").unwrap();
        let now = at("2026-11-06T10:00:00Z");
        assert_eq!(persistent.bastion(), None);
        let bastion = BastionAddress::new(host.clone(), 2222);
        persistent.set_bastion(Some(bastion.clone()));
        assert_eq!(persistent.bastion(), Some(&bastion));
        // Nothing holds a role yet, so nothing reaches it.
        assert!(!persistent.tcp_decision(&dev, &host, 2222, now).is_allowed());

        // The definitions are replaced, and give alice's environment a role: the policy
        // built from them is told where the bastion is as the one before was, and the
        // environment reaches it.
        let mut next = definitions();
        let hosts = PermissionSetId::new("hosts").unwrap();
        let role = Permission::Warpgate(WarpgateRole::new("staging").unwrap());
        next.permission_sets
            .push(PermissionSet::new(hosts.clone(), vec![role]));
        let alices = next.attachments.get_mut(&Principal::User(alice())).unwrap();
        alices.granted.push(hosts);
        persistent
            .replace_definitions(next, Via::AdminApi, None)
            .unwrap();
        assert_eq!(persistent.bastion(), Some(&bastion));
        assert!(persistent.tcp_decision(&dev, &host, 2222, now).is_allowed());
        assert!(persistent.check_domain(&dev, &host, now).is_allowed());

        // What comes from the store has not been told: no definition says where the
        // bastion is, and the configuration says it at every start.
        let loaded = PersistentPolicy::load(store, policy().request_limits()).unwrap();
        assert_eq!(loaded.bastion(), None);
        assert!(!loaded.tcp_decision(&dev, &host, 2222, now).is_allowed());

        // Told that there is none, the way is shut again.
        persistent.set_bastion(None);
        assert!(!persistent.tcp_decision(&dev, &host, 2222, now).is_allowed());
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

    #[test]
    fn what_changes_what_the_environments_hold_is_told_to_whoever_waits_for_it() {
        use mondenkind_store::{SecretKind, SecretSource, SecretSpec};

        let store = Arc::new(Store::open_in_memory().unwrap());
        store.replace_definitions(&definitions()).unwrap();
        let mut persistent = PersistentPolicy::load(store, policy().request_limits()).unwrap();
        let mut changes = persistent.changes();
        // Whether something was told since this was last asked.
        let mut told = move || {
            let told = changes.has_changed().unwrap();
            changes.mark_unchanged();
            told
        };
        let id = |id: &str| RequestId::new(id).unwrap();
        assert!(!told());

        // A request that is made gives nothing yet. Approved, it does; and revoked, it
        // gives nothing again.
        persistent
            .submit_request(request("r1", at("2026-11-06T10:00:00Z")))
            .unwrap();
        assert!(!told());
        let until = Some(at("2026-11-06T11:00:00Z"));
        persistent
            .approve_request(
                &id("r1"),
                &alice(),
                at("2026-11-06T10:01:00Z"),
                until,
                Via::Slack,
            )
            .unwrap();
        assert!(told());
        assert!(!told());
        persistent
            .revoke_request(&id("r1"), &alice(), at("2026-11-06T10:02:00Z"), Via::Slack)
            .unwrap();
        assert!(told());

        // One that is denied never gave anything, and neither did one that ran out
        // unanswered.
        persistent
            .submit_request(request("r2", at("2026-11-06T10:03:00Z")))
            .unwrap();
        persistent
            .deny_request(
                &id("r2"),
                &alice(),
                at("2026-11-06T10:04:00Z"),
                None,
                Via::Slack,
            )
            .unwrap();
        persistent
            .submit_request(request("r3", at("2026-11-06T10:05:00Z")))
            .unwrap();
        let (expired, outcome) = persistent.expire_overdue_requests(at("2026-11-06T10:30:00Z"));
        outcome.unwrap();
        assert_eq!(expired, [id("r3")]);
        assert!(!told());

        // What the policy refuses changes nothing: the approval of no request, and the
        // revocation of what was never approved.
        let later = at("2026-11-06T10:31:00Z");
        assert!(
            persistent
                .approve_request(&id("nope"), &alice(), later, None, Via::Slack)
                .is_err()
        );
        assert!(
            persistent
                .revoke_request(&id("r2"), &alice(), later, Via::Slack)
                .is_err()
        );
        assert!(!told());

        // A secret its owner stores or removes changes what a permission hands out, and
        // not what an environment holds.
        let mine = mondenkind_core::SecretName::new("mine").unwrap();
        persistent
            .put_owned_secret(OwnedSecret {
                owner: Principal::User(alice()),
                name: mine.clone(),
                spec: SecretSpec {
                    kind: SecretKind::GithubToken,
                    source: SecretSource::Stored {
                        nonce: vec![0; 12],
                        sealed: b"sealed".to_vec(),
                    },
                    description: String::new(),
                    readable: false,
                },
                updated_at: later,
                updated_by: alice(),
            })
            .unwrap();
        assert!(
            persistent
                .delete_owned_secret(&Principal::User(alice()), &mine, &alice(), later)
                .unwrap()
        );
        assert!(!told());

        // The definitions replaced: every set may give something else now. Ones that do
        // not fit together replace nothing.
        persistent
            .replace_definitions(definitions(), Via::AdminApi, None)
            .unwrap();
        assert!(told());
        let mut broken = definitions();
        let nowhere = PermissionSetId::new("nowhere").unwrap();
        let of_alice = broken.attachments.get_mut(&Principal::User(alice()));
        of_alice.unwrap().granted.push(nowhere);
        assert!(
            persistent
                .replace_definitions(broken, Via::AdminApi, None)
                .is_err()
        );
        assert!(!told());

        // Whoever begins to wait later is told of what changes from then on.
        let late = persistent.changes();
        assert!(!late.has_changed().unwrap());
        persistent
            .replace_definitions(definitions(), Via::AdminApi, None)
            .unwrap();
        assert!(late.has_changed().unwrap());
        assert!(told());
    }

    #[test]
    fn a_missing_environment_is_warned_of_when_it_goes_and_only_for_live_requests() {
        let now = at("2026-11-06T10:05:00Z");
        let with_dev = policy();
        let without_dev = Policy::new(Vec::new(), BTreeMap::new(), Vec::new()).unwrap();
        let pending = request("r1", at("2026-11-06T10:00:00Z"));

        // When the store is loaded, and when the environment has just gone.
        assert!(newly_orphaned(&pending, None, now));
        assert!(newly_orphaned(&pending, Some(&with_dev), now));
        // Not again on each later rebuild.
        assert!(!newly_orphaned(&pending, Some(&without_dev), now));

        // An approval counts while it lasts; what ended is history.
        let mut approved = pending.clone();
        approved
            .approve(
                alice(),
                at("2026-11-06T10:01:00Z"),
                Some(at("2026-11-06T10:10:00Z")),
            )
            .unwrap();
        assert!(newly_orphaned(&approved, Some(&with_dev), now));
        assert!(!newly_orphaned(
            &approved,
            Some(&with_dev),
            at("2026-11-06T10:10:00Z")
        ));
        let mut expired = pending.clone();
        expired.expire().unwrap();
        assert!(!newly_orphaned(&expired, None, now));
        assert!(!newly_orphaned(&expired, Some(&with_dev), now));
    }
}
