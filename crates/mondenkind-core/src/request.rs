//! Permission requests: how an environment asks for more than it was granted.

use jiff::{SignedDuration, Timestamp};

use crate::{EnvironmentId, Permission, PermissionSetId, Principal, RequestId, UserId};

/// One thing a request asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RequestedItem {
    /// A permission set the environment may request.
    Set(PermissionSetId),
    /// A single permission, proposed by the requester.
    Permission(Permission),
}

/// What became of a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RequestState {
    /// Waiting for a decision.
    Pending,
    /// Granted in full. The grants last until `expires_at`, or forever when `None`.
    Approved {
        by: UserId,
        at: Timestamp,
        expires_at: Option<Timestamp>,
    },
    /// Refused in full. The reason, if any, is shown to the requester.
    Denied {
        by: UserId,
        at: Timestamp,
        reason: Option<String>,
    },
    /// Nobody decided before the request timed out.
    Expired,
    /// Approved, then withdrawn before the grants expired.
    Revoked { by: UserId, at: Timestamp },
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RequestError {
    #[error("a request must ask for at least one item")]
    NoItems,
    #[error("the requested duration must be positive")]
    NonPositiveDuration,
    #[error("request {0} is not pending")]
    NotPending(RequestId),
    #[error("request {0} is not approved")]
    NotApproved(RequestId),
}

/// A request from an environment for permission sets or single permissions.
///
/// The request is a proposal: the approver decides how long the grants last, within the limits
/// the policy sets. The whole request is approved or denied; there is no partial approval.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PermissionRequest {
    pub id: RequestId,
    pub environment: EnvironmentId,
    /// Whose the environment was when the request was made. The request is the environment
    /// of that owner's: should the name come to be another owner's environment, the request
    /// is neither shown to it, nor decided for it, nor in force there. The policy fills it in
    /// when it takes the request; `None` before that, and for requests recorded before owners
    /// were kept.
    pub owner: Option<Principal>,
    /// Never empty.
    pub items: Vec<RequestedItem>,
    /// Written by the requester for the approver.
    pub reason: String,
    /// How long the requester would like the grants to last. `None` asks for no expiry.
    pub requested_for: Option<SignedDuration>,
    pub requested_at: Timestamp,
    pub state: RequestState,
}

impl PermissionRequest {
    /// Creates a pending request.
    pub fn new(
        id: RequestId,
        environment: EnvironmentId,
        items: Vec<RequestedItem>,
        reason: impl Into<String>,
        requested_for: Option<SignedDuration>,
        requested_at: Timestamp,
    ) -> Result<Self, RequestError> {
        if items.is_empty() {
            return Err(RequestError::NoItems);
        }
        if requested_for.is_some_and(|d| d.is_zero() || d.is_negative()) {
            return Err(RequestError::NonPositiveDuration);
        }
        Ok(Self {
            id,
            environment,
            owner: None,
            items,
            reason: reason.into(),
            requested_for,
            requested_at,
            state: RequestState::Pending,
        })
    }

    pub fn is_pending(&self) -> bool {
        self.state == RequestState::Pending
    }

    /// Whether a pending request has waited longer than `timeout` at `now`.
    pub fn is_overdue_at(&self, now: Timestamp, timeout: SignedDuration) -> bool {
        self.is_pending() && now.duration_since(self.requested_at) >= timeout
    }

    pub fn approve(
        &mut self,
        by: UserId,
        at: Timestamp,
        expires_at: Option<Timestamp>,
    ) -> Result<(), RequestError> {
        self.transition_from_pending(RequestState::Approved { by, at, expires_at })
    }

    pub fn deny(
        &mut self,
        by: UserId,
        at: Timestamp,
        reason: Option<String>,
    ) -> Result<(), RequestError> {
        self.transition_from_pending(RequestState::Denied { by, at, reason })
    }

    pub fn expire(&mut self) -> Result<(), RequestError> {
        self.transition_from_pending(RequestState::Expired)
    }

    pub fn revoke(&mut self, by: UserId, at: Timestamp) -> Result<(), RequestError> {
        if !matches!(self.state, RequestState::Approved { .. }) {
            return Err(RequestError::NotApproved(self.id.clone()));
        }
        self.state = RequestState::Revoked { by, at };
        Ok(())
    }

    fn transition_from_pending(&mut self, next: RequestState) -> Result<(), RequestError> {
        if !self.is_pending() {
            return Err(RequestError::NotPending(self.id.clone()));
        }
        self.state = next;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DomainMatcher, DomainName};

    fn at(value: &str) -> Timestamp {
        value.parse().unwrap()
    }

    fn alice() -> UserId {
        UserId::new("alice").unwrap()
    }

    fn items() -> Vec<RequestedItem> {
        vec![
            RequestedItem::Set(PermissionSetId::new("prod").unwrap()),
            RequestedItem::Permission(Permission::domain(DomainMatcher::Exact(
                DomainName::parse("api.github.com").unwrap(),
            ))),
        ]
    }

    fn request() -> PermissionRequest {
        PermissionRequest::new(
            RequestId::new("r1").unwrap(),
            EnvironmentId::new("dev").unwrap(),
            items(),
            "deploy",
            Some(SignedDuration::from_hours(1)),
            at("2026-11-05T10:00:00Z"),
        )
        .unwrap()
    }

    #[test]
    fn new_requests_are_pending_and_validated() {
        let request = request();
        assert!(request.is_pending());
        assert_eq!(request.items, items());
        assert_eq!(request.reason, "deploy");

        let no_items = PermissionRequest::new(
            RequestId::new("r2").unwrap(),
            EnvironmentId::new("dev").unwrap(),
            Vec::new(),
            "",
            None,
            at("2026-11-05T10:00:00Z"),
        );
        assert_eq!(no_items.unwrap_err(), RequestError::NoItems);

        for bad in [SignedDuration::ZERO, SignedDuration::from_hours(-1)] {
            let result = PermissionRequest::new(
                RequestId::new("r3").unwrap(),
                EnvironmentId::new("dev").unwrap(),
                items(),
                "",
                Some(bad),
                at("2026-11-05T10:00:00Z"),
            );
            assert_eq!(result.unwrap_err(), RequestError::NonPositiveDuration);
        }
    }

    #[test]
    fn pending_requests_become_overdue_after_the_timeout() {
        let request = request();
        let timeout = SignedDuration::from_mins(30);
        assert!(!request.is_overdue_at(at("2026-11-05T10:29:59Z"), timeout));
        assert!(request.is_overdue_at(at("2026-11-05T10:30:00Z"), timeout));

        let mut approved = request.clone();
        approved
            .approve(alice(), at("2026-11-05T10:05:00Z"), None)
            .unwrap();
        assert!(!approved.is_overdue_at(at("2026-11-05T12:00:00Z"), timeout));
    }

    #[test]
    fn pending_can_be_approved_denied_or_expired_once() {
        let mut request = request();
        request
            .approve(
                alice(),
                at("2026-11-05T10:05:00Z"),
                Some(at("2026-11-05T11:05:00Z")),
            )
            .unwrap();
        assert_eq!(
            request.state,
            RequestState::Approved {
                by: alice(),
                at: at("2026-11-05T10:05:00Z"),
                expires_at: Some(at("2026-11-05T11:05:00Z")),
            }
        );
        assert_eq!(
            request.deny(alice(), at("2026-11-05T10:06:00Z"), None),
            Err(RequestError::NotPending(request.id.clone()))
        );
        assert_eq!(
            request.expire(),
            Err(RequestError::NotPending(request.id.clone()))
        );

        let mut request = self::request();
        request
            .deny(alice(), at("2026-11-05T10:05:00Z"), Some("not now".into()))
            .unwrap();
        assert_eq!(
            request.state,
            RequestState::Denied {
                by: alice(),
                at: at("2026-11-05T10:05:00Z"),
                reason: Some("not now".into()),
            }
        );
        assert!(
            request
                .approve(alice(), at("2026-11-05T10:06:00Z"), None)
                .is_err()
        );

        let mut request = self::request();
        request.expire().unwrap();
        assert_eq!(request.state, RequestState::Expired);
    }

    #[test]
    fn only_approved_requests_can_be_revoked() {
        let mut request = request();
        assert_eq!(
            request.revoke(alice(), at("2026-11-05T10:05:00Z")),
            Err(RequestError::NotApproved(request.id.clone()))
        );

        request
            .approve(alice(), at("2026-11-05T10:05:00Z"), None)
            .unwrap();
        request.revoke(alice(), at("2026-11-05T10:30:00Z")).unwrap();
        assert_eq!(
            request.state,
            RequestState::Revoked {
                by: alice(),
                at: at("2026-11-05T10:30:00Z"),
            }
        );
        assert!(request.revoke(alice(), at("2026-11-05T10:31:00Z")).is_err());
    }
}
