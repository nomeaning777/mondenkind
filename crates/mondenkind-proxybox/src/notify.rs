//! Keeps approvers informed over an [`ApprovalChannel`].
//!
//! Request handling never waits for the channel: the places that change requests (the API, the
//! expiry sweep) drop a [`RequestEvent`] into [`Notifications`] and move on. A [`Notifier`] task
//! turns the events into posts and updates, in order, and only ever logs when the channel fails.
//! Decisions made in the channel itself are not events; the channel updates its own message from
//! the result it gets back from the handler.

use std::collections::BTreeMap;

use mondenkind_approval::{ApprovalChannel, MessageRef, Recipient};
use mondenkind_core::RequestId;
use mondenkind_store::ChannelMessage;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::api::request_view;
use crate::state::{SharedPolicy, read};

/// Something approvers should hear about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RequestEvent {
    /// A new pending request; its approver gets a post.
    Submitted(RequestId),
    /// The request left the pending state, or its grants ended; the post is updated.
    Changed(RequestId),
}

/// Sender side: cheap to clone, and a no-op when no channel is configured.
#[derive(Clone, Debug, Default)]
pub struct Notifications(Option<mpsc::UnboundedSender<RequestEvent>>);

impl Notifications {
    /// Notifications that go nowhere.
    pub fn none() -> Self {
        Self(None)
    }

    pub fn submitted(&self, request: &RequestId) {
        self.send(RequestEvent::Submitted(request.clone()));
    }

    pub fn changed(&self, request: &RequestId) {
        self.send(RequestEvent::Changed(request.clone()));
    }

    fn send(&self, event: RequestEvent) {
        if let Some(sender) = &self.0
            && sender.send(event).is_err()
        {
            warn!("the notifier is gone; approvers will not hear about this request");
        }
    }
}

/// Receiver side: owns the channel and remembers what it posted. Approvers are reached at
/// the contact the definitions give them for the channel, as they stand at posting time.
pub struct Notifier {
    policy: SharedPolicy,
    channel: Box<dyn ApprovalChannel>,
    posted: BTreeMap<RequestId, MessageRef>,
    events: mpsc::UnboundedReceiver<RequestEvent>,
}

impl Notifier {
    pub fn new(policy: SharedPolicy, channel: Box<dyn ApprovalChannel>) -> (Notifications, Self) {
        let (sender, events) = mpsc::unbounded_channel();
        let notifier = Self {
            policy,
            channel,
            posted: BTreeMap::new(),
            events,
        };
        (Notifications(Some(sender)), notifier)
    }

    /// Remembers messages posted before, typically restored from the store, so that their
    /// requests can still be updated.
    pub fn with_posted(mut self, posted: BTreeMap<RequestId, MessageRef>) -> Self {
        self.posted = posted;
        self
    }

    /// Handles events until every [`Notifications`] handle is dropped.
    pub async fn run(mut self) {
        while let Some(event) = self.events.recv().await {
            self.handle(event).await;
        }
    }

    async fn handle(&mut self, event: RequestEvent) {
        match event {
            RequestEvent::Submitted(id) => self.post(id).await,
            RequestEvent::Changed(id) => self.update(id).await,
        }
    }

    async fn post(&mut self, id: RequestId) {
        // The view and the recipient are taken under the lock; the channel is called outside it.
        let prepared = {
            let policy = read(&self.policy);
            let Some(request) = policy.request(&id) else {
                warn!(request = %id, "submitted request vanished before it was posted");
                return;
            };
            let Some(environment) = policy.environment(&request.environment) else {
                warn!(request = %id, environment = %request.environment, "request belongs to an unknown environment");
                return;
            };
            let Some(approver) = policy.approver(environment) else {
                warn!(request = %id, environment = %request.environment, "nobody can approve this request; not posting it");
                return;
            };
            let Some(recipient) = policy.contact(approver, self.channel.name()) else {
                warn!(request = %id, %approver, channel = self.channel.name(), "approver has no contact on the channel; not posting");
                return;
            };
            (
                Recipient::new(recipient),
                approver.clone(),
                request_view(&policy, request),
            )
        };
        let (recipient, approver, view) = prepared;
        match self.channel.post(&recipient, &view).await {
            Ok(message) => {
                info!(request = %id, %approver, %recipient, %message, "request posted to the approver");
                let record = ChannelMessage {
                    channel: self.channel.name().to_owned(),
                    message: message.to_string(),
                };
                if let Err(error) = read(&self.policy).store().set_channel_message(&id, &record) {
                    warn!(request = %id, %error, "could not save where the request was posted; it cannot be updated after a restart");
                }
                self.posted.insert(id, message);
            }
            Err(error) => warn!(request = %id, %recipient, %error, "could not post the request"),
        }
    }

    async fn update(&mut self, id: RequestId) {
        let Some(message) = self.posted.get(&id) else {
            debug!(request = %id, "request was never posted; nothing to update");
            return;
        };
        let view = {
            let policy = read(&self.policy);
            let Some(request) = policy.request(&id) else {
                warn!(request = %id, "changed request vanished");
                return;
            };
            request_view(&policy, request)
        };
        match self.channel.update(message, &view).await {
            Ok(()) => debug!(request = %id, %message, "post updated"),
            Err(error) => warn!(request = %id, %message, %error, "could not update the post"),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::{Arc, Mutex};

    use async_trait::async_trait;
    use jiff::Timestamp;
    use mondenkind_api as api;
    use mondenkind_approval::ChannelError;
    use mondenkind_core::{
        Attachment, DomainMatcher, DomainName, EnvironmentId, IsolatedEnvironment, Permission,
        PermissionRequest, PermissionSet, PermissionSetId, Policy, Principal, RequestedItem,
        UserId,
    };

    use super::*;

    /// What a fake channel was asked to do.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(crate) enum Call {
        Post {
            to: String,
            request: String,
            state: String,
        },
        Update {
            message: String,
            request: String,
            state: String,
        },
    }

    /// Records calls; fails every call when `broken`.
    #[derive(Clone, Default)]
    pub(crate) struct FakeChannel {
        pub(crate) calls: Arc<Mutex<Vec<Call>>>,
        pub(crate) broken: bool,
    }

    fn state_name(state: &api::RequestState) -> String {
        serde_json::to_value(state).unwrap()["state"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    #[async_trait]
    impl ApprovalChannel for FakeChannel {
        fn name(&self) -> &str {
            "fake"
        }

        async fn post(
            &self,
            to: &Recipient,
            request: &api::PermissionRequest,
        ) -> Result<MessageRef, ChannelError> {
            if self.broken {
                return Err("slack is down".into());
            }
            self.calls.lock().unwrap().push(Call::Post {
                to: to.to_string(),
                request: request.id.clone(),
                state: state_name(&request.state),
            });
            Ok(MessageRef::new(format!("{to}:{}", request.id)))
        }

        async fn update(
            &self,
            message: &MessageRef,
            request: &api::PermissionRequest,
        ) -> Result<(), ChannelError> {
            self.calls.lock().unwrap().push(Call::Update {
                message: message.to_string(),
                request: request.id.clone(),
                state: state_name(&request.state),
            });
            Ok(())
        }
    }

    fn user(name: &str) -> UserId {
        UserId::new(name).unwrap()
    }

    /// alice owns `dev`, bob owns `other`; both may request `prod`. Only alice has a contact.
    fn notifier(channel: FakeChannel) -> (Notifications, Notifier, SharedPolicy) {
        let prod = PermissionSet::new(
            PermissionSetId::new("prod").unwrap(),
            vec![Permission::Domain(DomainMatcher::Suffix(
                DomainName::parse("prod.example.net").unwrap(),
            ))],
        );
        let attachment = Attachment {
            granted: Vec::new(),
            requestable: vec![PermissionSetId::new("prod").unwrap()],
        };
        let policy = Policy::new(
            vec![prod],
            BTreeMap::from([
                (Principal::User(user("alice")), attachment.clone()),
                (Principal::User(user("bob")), attachment),
            ]),
            vec![
                IsolatedEnvironment::new(
                    EnvironmentId::new("dev").unwrap(),
                    Principal::User(user("alice")),
                ),
                IsolatedEnvironment::new(
                    EnvironmentId::new("other").unwrap(),
                    Principal::User(user("bob")),
                ),
            ],
        )
        .unwrap();
        let mut definitions = mondenkind_store::Definitions::default();
        definitions.contacts.insert(
            user("alice"),
            BTreeMap::from([("fake".to_owned(), "D0ALICE".to_owned())]),
        );
        let policy = crate::state::shared_in_memory_with(policy, definitions);
        let (notifications, notifier) = Notifier::new(policy.clone(), Box::new(channel));
        (notifications, notifier, policy)
    }

    fn submit(policy: &SharedPolicy, id: &str, environment: &str) -> RequestId {
        let id = RequestId::new(id).unwrap();
        crate::state::write(policy)
            .submit_request(
                PermissionRequest::new(
                    id.clone(),
                    EnvironmentId::new(environment).unwrap(),
                    vec![RequestedItem::Set(PermissionSetId::new("prod").unwrap())],
                    "deploy",
                    None,
                    Timestamp::now(),
                )
                .unwrap(),
            )
            .unwrap();
        id
    }

    #[tokio::test]
    async fn submitted_requests_are_posted_and_changes_update_the_post() {
        let channel = FakeChannel::default();
        let (notifications, mut notifier, policy) = notifier(channel.clone());
        let id = submit(&policy, "r1", "dev");

        notifications.submitted(&id);
        let event = notifier.events.recv().await.unwrap();
        notifier.handle(event).await;
        crate::state::write(&policy)
            .deny_request(&id, &user("alice"), Timestamp::now(), None)
            .unwrap();
        notifications.changed(&id);
        drop(notifications);
        notifier.run().await;

        assert_eq!(
            read(&policy).store().channel_messages().unwrap(),
            BTreeMap::from([(
                id,
                ChannelMessage {
                    channel: "fake".into(),
                    message: "D0ALICE:r1".into()
                }
            )])
        );
        assert_eq!(
            *channel.calls.lock().unwrap(),
            vec![
                Call::Post {
                    to: "D0ALICE".into(),
                    request: "r1".into(),
                    state: "pending".into()
                },
                Call::Update {
                    message: "D0ALICE:r1".into(),
                    request: "r1".into(),
                    state: "denied".into()
                },
            ]
        );
    }

    #[tokio::test]
    async fn approvers_without_a_recipient_are_skipped_and_never_updated() {
        let channel = FakeChannel::default();
        let (notifications, notifier, policy) = notifier(channel.clone());
        let id = submit(&policy, "r2", "other");

        notifications.submitted(&id);
        notifications.changed(&id);
        drop(notifications);
        notifier.run().await;

        assert!(channel.calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_failed_post_is_forgotten() {
        let channel = FakeChannel {
            broken: true,
            ..Default::default()
        };
        let (_notifications, mut notifier, policy) = notifier(channel.clone());
        let id = submit(&policy, "r3", "dev");

        notifier.handle(RequestEvent::Submitted(id.clone())).await;
        notifier.handle(RequestEvent::Changed(id)).await;

        assert!(notifier.posted.is_empty());
        assert!(channel.calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn events_for_unknown_requests_are_ignored() {
        let channel = FakeChannel::default();
        let (_notifications, mut notifier, _policy) = notifier(channel.clone());
        let id = RequestId::new("ghost").unwrap();

        notifier.handle(RequestEvent::Submitted(id.clone())).await;
        notifier.handle(RequestEvent::Changed(id)).await;

        assert!(channel.calls.lock().unwrap().is_empty());
    }

    #[test]
    fn no_notifications_is_silent() {
        Notifications::none().submitted(&RequestId::new("r").unwrap());
        Notifications::default().changed(&RequestId::new("r").unwrap());
    }
}
