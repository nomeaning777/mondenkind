//! Decisions arriving from approval channels, applied to the policy.
//!
//! A channel hands over a [`Decision`] made by an [`Actor`] it knows by the service's id. This
//! module maps the actor to a user, performs the decision exactly as the admin API would, and
//! answers with the same view and the same error codes, so an approver sees one behaviour
//! whichever way they decide.

use jiff::Timestamp;
use mondenkind_api as api;
use mondenkind_approval::{Action, Actor, Decision, DecisionError, DecisionHandler};
use mondenkind_core::UserId;
use tracing::info;

use crate::api::{ApiError, request_id, request_view};
use crate::duration::span_to_duration;
use crate::notify::Notifications;
use crate::state::{SharedPolicy, read, write};

/// Applies the decisions of one channel to a shared policy.
pub struct PolicyDecisionHandler {
    policy: SharedPolicy,
    /// The channel's name, under which the users' contacts are kept.
    channel: &'static str,
    /// Told about decisions, so that the posts of the other approvers get updated.
    notifications: Notifications,
}

impl PolicyDecisionHandler {
    /// The channel, for the audit trail.
    fn via(&self) -> mondenkind_store::Via {
        match self.channel {
            crate::definitions::SLACK_CHANNEL => mondenkind_store::Via::Slack,
            crate::definitions::MATRIX_CHANNEL => mondenkind_store::Via::Matrix,
            _ => mondenkind_store::Via::System,
        }
    }

    pub fn new(policy: SharedPolicy, channel: &'static str) -> Self {
        Self {
            policy,
            channel,
            notifications: Notifications::none(),
        }
    }

    pub fn with_notifications(mut self, notifications: Notifications) -> Self {
        self.notifications = notifications;
        self
    }

    /// The user behind `actor`, by the contacts of the moment.
    fn user(&self, actor: &Actor) -> Result<UserId, DecisionError> {
        read(&self.policy)
            .user_by_contact(self.channel, actor.as_str())
            .cloned()
            .ok_or_else(|| DecisionError::UnknownActor(actor.clone()))
    }
}

impl From<ApiError> for DecisionError {
    fn from(error: ApiError) -> Self {
        DecisionError::Refused(error.body)
    }
}

impl DecisionHandler for PolicyDecisionHandler {
    async fn decide(&self, decision: Decision) -> Result<api::PermissionRequest, DecisionError> {
        let by = &self.user(&decision.actor)?;
        let id = request_id(&decision.request)?;
        let now = Timestamp::now();
        let mut policy = write(&self.policy);
        match decision.action {
            Action::Approve { expires_in } => {
                let expires_at = expires_in
                    .map(|span| {
                        span_to_duration(span).map_err(|e| ApiError::invalid(e.to_string()))
                    })
                    .transpose()?
                    .map(|duration| now + duration);
                policy
                    .approve_request(&id, by, now, expires_at, self.via())
                    .map_err(ApiError::from)?;
                info!(request = %id, %by, actor = %decision.actor, ?expires_at, "permission request approved");
            }
            Action::Deny { reason } => {
                policy
                    .deny_request(&id, by, now, reason, self.via())
                    .map_err(ApiError::from)?;
                info!(request = %id, %by, actor = %decision.actor, "permission request denied");
            }
        }
        self.notifications.changed(&id);
        Ok(request_view(
            &policy,
            &policy.request(&id).expect("just decided").clone(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use jiff::SignedDuration;
    use mondenkind_core::{
        Attachment, DomainMatcher, DomainName, EnvironmentId, IsolatedEnvironment, Permission,
        PermissionRequest, PermissionSet, PermissionSetId, Policy, Principal, RequestId,
        RequestLimits, RequestedItem,
    };

    use super::*;

    const ALICE_IN_SLACK: &str = "U0ALICE";

    /// alice owns `dev` and may request `prod` (max 1h); one pending request `r1` for it.
    fn handler() -> PolicyDecisionHandler {
        handler_on("slack", ALICE_IN_SLACK)
    }

    /// As [`handler`], with alice known on `channel` as `contact`.
    fn handler_on(channel: &'static str, contact: &str) -> PolicyDecisionHandler {
        let alice = UserId::new("alice").unwrap();
        let mut prod = PermissionSet::new(
            PermissionSetId::new("prod").unwrap(),
            vec![Permission::domain(DomainMatcher::Suffix(
                DomainName::parse("prod.example.net").unwrap(),
            ))],
        );
        prod.max_request_duration = Some(SignedDuration::from_hours(1));
        let dev = IsolatedEnvironment::new(
            EnvironmentId::new("dev").unwrap(),
            Principal::User(alice.clone()),
        );
        let mut policy = Policy::new(
            vec![prod],
            BTreeMap::from([(
                Principal::User(alice.clone()),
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
            pending_timeout: SignedDuration::from_hours(1),
            default_max_duration: Some(SignedDuration::from_mins(30)),
            ..RequestLimits::default()
        });
        policy
            .submit_request(
                PermissionRequest::new(
                    RequestId::new("r1").unwrap(),
                    EnvironmentId::new("dev").unwrap(),
                    vec![RequestedItem::Set(PermissionSetId::new("prod").unwrap())],
                    "deploy",
                    None,
                    Timestamp::now(),
                )
                .unwrap(),
            )
            .unwrap();
        let mut definitions = mondenkind_store::Definitions::default();
        definitions.contacts.insert(
            alice,
            BTreeMap::from([(channel.to_owned(), contact.to_owned())]),
        );
        PolicyDecisionHandler::new(
            crate::state::shared_in_memory_with(policy, definitions),
            channel,
        )
    }

    /// Group `infra` (members alice and bob) owns `shared`, which has one pending request,
    /// `r1`, and the group names a place for its requests. carol is a user as well, known
    /// on Slack as the others are, and no member.
    fn group_handler() -> PolicyDecisionHandler {
        use mondenkind_core::GroupId;
        let user = |name: &str| UserId::new(name).unwrap();
        let infra = GroupId::new("infra").unwrap();
        let prod = PermissionSetId::new("prod").unwrap();
        let mut policy = Policy::build(
            vec![PermissionSet::new(
                prod.clone(),
                vec![Permission::domain(DomainMatcher::Suffix(
                    DomainName::parse("prod.example.net").unwrap(),
                ))],
            )],
            BTreeMap::from([
                (Principal::User(user("alice")), Attachment::default()),
                (Principal::User(user("bob")), Attachment::default()),
                (Principal::User(user("carol")), Attachment::default()),
                (
                    Principal::Group(infra.clone()),
                    Attachment {
                        granted: Vec::new(),
                        requestable: vec![prod.clone()],
                        selectable: Vec::new(),
                    },
                ),
            ]),
            vec![IsolatedEnvironment::new(
                EnvironmentId::new("shared").unwrap(),
                Principal::Group(infra.clone()),
            )],
            BTreeMap::new(),
            BTreeMap::from([(
                infra.clone(),
                [user("alice"), user("bob")].into_iter().collect(),
            )]),
            BTreeMap::new(),
        )
        .unwrap();
        policy
            .submit_request(
                PermissionRequest::new(
                    RequestId::new("r1").unwrap(),
                    EnvironmentId::new("shared").unwrap(),
                    vec![RequestedItem::Set(prod)],
                    "deploy",
                    None,
                    Timestamp::now(),
                )
                .unwrap(),
            )
            .unwrap();
        let mut definitions = mondenkind_store::Definitions::default();
        for (name, contact) in [("alice", "U0ALICE"), ("bob", "U0BOB"), ("carol", "U0CAROL")] {
            definitions.contacts.insert(
                user(name),
                BTreeMap::from([("slack".to_owned(), contact.to_owned())]),
            );
        }
        definitions.group_contacts.insert(
            infra,
            BTreeMap::from([("slack".to_owned(), "C0INFRA".to_owned())]),
        );
        PolicyDecisionHandler::new(
            crate::state::shared_in_memory_with(policy, definitions),
            "slack",
        )
    }

    fn decision(actor: &str, request: &str, action: Action) -> Decision {
        Decision {
            request: request.into(),
            actor: Actor::new(actor),
            action,
        }
    }

    #[tokio::test]
    async fn a_mapped_actor_approves_as_the_user() {
        let handler = handler();
        let request = handler
            .decide(decision(
                ALICE_IN_SLACK,
                "r1",
                Action::Approve {
                    expires_in: Some("30m".parse().unwrap()),
                },
            ))
            .await
            .unwrap();
        assert!(
            matches!(&request.state, api::RequestState::Approved { by, expires_at: Some(_), .. } if by == "alice"),
            "{:?}",
            request.state
        );
    }

    #[tokio::test]
    async fn decisions_over_matrix_are_the_matrix_ids_and_recorded_as_made_there() {
        let handler = handler_on(crate::definitions::MATRIX_CHANNEL, "@alice:example.org");
        // Her Slack id means nothing here.
        let error = handler
            .decide(decision(
                ALICE_IN_SLACK,
                "r1",
                Action::Deny { reason: None },
            ))
            .await
            .unwrap_err();
        assert_eq!(
            error,
            DecisionError::UnknownActor(Actor::new(ALICE_IN_SLACK))
        );
        let request = handler
            .decide(decision(
                "@alice:example.org",
                "r1",
                Action::Approve {
                    expires_in: Some("30m".parse().unwrap()),
                },
            ))
            .await
            .unwrap();
        assert!(
            matches!(&request.state, api::RequestState::Approved { by, .. } if by == "alice"),
            "{:?}",
            request.state
        );
        let trail = crate::state::read(&handler.policy)
            .store()
            .audit_since(Timestamp::UNIX_EPOCH, None)
            .unwrap();
        let approved = trail
            .iter()
            .find(|event| event.kind == "request.approved")
            .expect("the approval is on the trail");
        assert_eq!(approved.via.as_deref(), Some("matrix"));
        assert_eq!(approved.actor.as_deref(), Some("alice"));
    }

    #[tokio::test]
    async fn a_mapped_actor_denies_with_a_reason() {
        let handler = handler();
        let request = handler
            .decide(decision(
                ALICE_IN_SLACK,
                "r1",
                Action::Deny {
                    reason: Some("not now".into()),
                },
            ))
            .await
            .unwrap();
        assert!(
            matches!(&request.state, api::RequestState::Denied { denial_reason: Some(reason), .. } if reason == "not now"),
            "{:?}",
            request.state
        );
    }

    #[tokio::test]
    async fn unknown_actors_change_nothing() {
        let handler = handler();
        let error = handler
            .decide(decision("U0MALLORY", "r1", Action::Deny { reason: None }))
            .await
            .unwrap_err();
        assert_eq!(error, DecisionError::UnknownActor(Actor::new("U0MALLORY")));
        let policy = crate::state::read(&handler.policy);
        assert!(
            policy
                .request(&RequestId::new("r1").unwrap())
                .unwrap()
                .is_pending()
        );
    }

    #[tokio::test]
    async fn whoever_sees_a_groups_request_decides_it_only_as_a_member() {
        // A request posted in a place is seen, buttons and all, by whoever is there: users
        // who are not of the group, and people the definitions do not know.
        let handler = group_handler();
        let pending = || {
            crate::state::read(&handler.policy)
                .request(&RequestId::new("r1").unwrap())
                .unwrap()
                .is_pending()
        };
        for action in [
            Action::Approve { expires_in: None },
            Action::Deny {
                reason: Some("no".into()),
            },
        ] {
            let error = handler
                .decide(decision("U0CAROL", "r1", action))
                .await
                .unwrap_err();
            assert!(
                matches!(
                    &error,
                    DecisionError::Refused(api::Error {
                        code: api::ErrorCode::NotAnApprover,
                        ..
                    })
                ),
                "{error:?}"
            );
            // What carol is shown, and she alone.
            assert_eq!(
                error.to_string(),
                "request r1: carol is not one of its approvers"
            );
            assert!(pending());
        }
        // Nobody is the place, and nobody is a stranger.
        for actor in ["C0INFRA", "U0MALLORY"] {
            let error = handler
                .decide(decision(actor, "r1", Action::Approve { expires_in: None }))
                .await
                .unwrap_err();
            assert_eq!(error, DecisionError::UnknownActor(Actor::new(actor)));
            assert_eq!(error.to_string(), format!("{actor} is not a known user"));
            assert!(pending());
        }
        // A member decides, as the member.
        let request = handler
            .decide(decision(
                "U0BOB",
                "r1",
                Action::Approve { expires_in: None },
            ))
            .await
            .unwrap();
        assert!(
            matches!(&request.state, api::RequestState::Approved { by, .. } if by == "bob"),
            "{:?}",
            request.state
        );
    }

    #[tokio::test]
    async fn policy_refusals_carry_the_api_error_code() {
        let handler = handler();
        let error = handler
            .decide(decision(
                ALICE_IN_SLACK,
                "r1",
                Action::Approve {
                    expires_in: Some("2h".parse().unwrap()),
                },
            ))
            .await
            .unwrap_err();
        assert!(
            matches!(
                &error,
                DecisionError::Refused(api::Error {
                    code: api::ErrorCode::ApprovalTooLong,
                    ..
                })
            ),
            "{error:?}"
        );

        let error = handler
            .decide(decision("U0ALICE", "nope", Action::Deny { reason: None }))
            .await
            .unwrap_err();
        assert!(
            matches!(
                &error,
                DecisionError::Refused(api::Error {
                    code: api::ErrorCode::UnknownRequest,
                    ..
                })
            ),
            "{error:?}"
        );

        let error = handler
            .decide(decision(
                ALICE_IN_SLACK,
                "r1",
                Action::Approve {
                    expires_in: Some("1 month".parse().unwrap()),
                },
            ))
            .await
            .unwrap_err();
        assert!(
            matches!(
                &error,
                DecisionError::Refused(api::Error {
                    code: api::ErrorCode::InvalidRequest,
                    ..
                })
            ),
            "{error:?}"
        );

        // Nor is an expiry no time can be counted to. The approver is told so; the click
        // used to end the task that handled it, with nothing said.
        let error = handler
            .decide(decision(
                ALICE_IN_SLACK,
                "r1",
                Action::Approve {
                    expires_in: Some("3000000d".parse().unwrap()),
                },
            ))
            .await
            .unwrap_err();
        assert!(
            matches!(
                &error,
                DecisionError::Refused(api::Error {
                    code: api::ErrorCode::InvalidRequest,
                    message,
                }) if message.contains("at most 1000 years")
            ),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn a_decided_request_cannot_be_decided_again() {
        let handler = handler();
        handler
            .decide(decision(
                ALICE_IN_SLACK,
                "r1",
                Action::Deny { reason: None },
            ))
            .await
            .unwrap();
        let error = handler
            .decide(decision(
                ALICE_IN_SLACK,
                "r1",
                Action::Approve { expires_in: None },
            ))
            .await
            .unwrap_err();
        assert!(
            matches!(
                &error,
                DecisionError::Refused(api::Error {
                    code: api::ErrorCode::NotPending,
                    ..
                })
            ),
            "{error:?}"
        );
    }
}
