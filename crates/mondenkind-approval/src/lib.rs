//! Mondenkind Approval
//!
//! The seam between ProxyBox and the places where people decide permission requests: a Slack
//! workspace today, a Matrix room later. Two traits face each other across it. An
//! [`ApprovalChannel`] carries requests out to approvers and is implemented by each service
//! backend; a [`DecisionHandler`] takes the approvers' decisions back in and is implemented by
//! ProxyBox. A backend knows how to talk to its service and how to render a request, and nothing
//! about the policy; the handler applies decisions to the policy and knows nothing about the
//! service.
//!
//! Requests cross the seam as [`mondenkind_api::PermissionRequest`], the view clients get over
//! HTTP, so a channel shows exactly what the API reports. Identifiers of the service (who acted,
//! where to post, which message was posted) are opaque strings here; only the backend that
//! produced them reads them, and mapping an [`Actor`] to a user is the handler's job.

use std::future::Future;

use async_trait::async_trait;
use jiff::Span;
use mondenkind_api::PermissionRequest;

/// Where a channel delivers a request: a Slack channel or user id, a Matrix room id.
///
/// ProxyBox resolves an approver to a recipient from its configuration; the channel only reads
/// its own kind of recipient.
#[derive(
    Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, derive_more::AsRef, derive_more::Display,
)]
#[as_ref(str)]
pub struct Recipient(String);

/// A person acting in a channel, by the service's own id: `U0…` in Slack, `@alice:example.org`
/// in Matrix.
#[derive(
    Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, derive_more::AsRef, derive_more::Display,
)]
#[as_ref(str)]
pub struct Actor(String);

/// A message a channel posted, in whatever form lets that channel find it again.
#[derive(
    Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, derive_more::AsRef, derive_more::Display,
)]
#[as_ref(str)]
pub struct MessageRef(String);

macro_rules! opaque_string {
    ($($name:ident),*) => {$(
        impl $name {
            pub fn new(value: impl Into<String>) -> Self {
                Self(value.into())
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }
    )*};
}

opaque_string!(Recipient, Actor, MessageRef);

/// What an actor chose to do with a pending request.
#[derive(Clone, Debug)]
pub enum Action {
    /// Grant what was asked, for `expires_in` from now; `None` asks for grants without expiry.
    Approve {
        expires_in: Option<Span>,
    },
    Deny {
        reason: Option<String>,
    },
}

/// A decision made in a channel, before the policy has seen it.
#[derive(Clone, Debug)]
pub struct Decision {
    /// Id of the request, as the channel received it in the posted message.
    pub request: String,
    pub actor: Actor,
    pub action: Action,
}

/// Why a decision was not applied. Shown to the actor by the channel.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DecisionError {
    /// The actor is not mapped to any user.
    #[error("{0} is not a known user")]
    UnknownActor(Actor),
    /// The policy refused the decision, for the reason the API would give.
    #[error("{}", .0.message)]
    Refused(mondenkind_api::Error),
}

/// Applies a decision from a channel to the policy.
///
/// On success the returned request reflects the decision, and the channel updates its message
/// from it. Decisions that fail are reported to the actor and change nothing.
pub trait DecisionHandler: Send + Sync + 'static {
    fn decide(
        &self,
        decision: Decision,
    ) -> impl Future<Output = Result<PermissionRequest, DecisionError>> + Send;
}

/// Failure of the service behind a channel. Logged by the caller; never shown to approvers.
pub type ChannelError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// Carries requests to approvers over one service.
///
/// A channel updates its own message when it carried the decision itself; ProxyBox calls
/// [`update`](Self::update) for changes that happened elsewhere, such as an approval over the
/// API, expiry, or revocation.
///
/// A service has room for only so much in a message. ProxyBox asks [`fits`](Self::fits)
/// before it takes a request, and takes none that the channel cannot show whole: nobody is
/// to decide what they were not shown, and whoever asks hears at once.
#[async_trait]
pub trait ApprovalChannel: Send + Sync {
    /// The service's name, as in `slack`; keys the records of where requests were posted.
    fn name(&self) -> &str;

    /// Whether the channel shows `request` to an approver whole: everything it asks for and
    /// its reason to the end. When it does not, what is in the way, in words for whoever
    /// asked: what is too long, by what measure, and what to do about it.
    fn fits(&self, request: &PermissionRequest) -> Result<(), String>;

    /// Posts a pending request to `to`, with whatever controls the service offers to decide it.
    async fn post(
        &self,
        to: &Recipient,
        request: &PermissionRequest,
    ) -> Result<MessageRef, ChannelError>;

    /// Rewrites an earlier post to show the request's current state.
    async fn update(
        &self,
        message: &MessageRef,
        request: &PermissionRequest,
    ) -> Result<(), ChannelError>;
}

#[cfg(test)]
mod tests {
    use mondenkind_api::ErrorCode;

    use super::*;

    #[test]
    fn errors_read_as_the_actor_should_see_them() {
        let unknown = DecisionError::UnknownActor(Actor::new("U0123"));
        assert_eq!(unknown.to_string(), "U0123 is not a known user");

        let refused = DecisionError::Refused(mondenkind_api::Error {
            code: ErrorCode::ApprovalTooLong,
            message: "approval may last at most PT1H".into(),
        });
        assert_eq!(refused.to_string(), "approval may last at most PT1H");
    }

    #[test]
    fn opaque_ids_keep_their_text() {
        let message = MessageRef::new("C0123:1699999999.000100");
        assert_eq!(message.as_str(), "C0123:1699999999.000100");
        assert_eq!(message.to_string(), "C0123:1699999999.000100");
        let recipient = Recipient::new("C0123");
        assert_eq!(AsRef::<str>::as_ref(&recipient), "C0123");
    }
}
