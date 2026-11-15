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
use mondenkind_store::ChannelPost;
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

/// A pair of sender and receiver; the receiver goes to [`Notifier::new`].
pub fn channel() -> (Notifications, mpsc::UnboundedReceiver<RequestEvent>) {
    let (sender, events) = mpsc::unbounded_channel();
    (Notifications(Some(sender)), events)
}

/// Receiver side: owns the channel and remembers what it posted. Every approver of the
/// environment is reached at the contact the definitions give them for the channel, as
/// they stand at posting time; one decision updates every post. A request made when the
/// environment's name was another owner's is posted to nobody: it is not the present
/// approvers' to see or decide.
pub struct Notifier {
    policy: SharedPolicy,
    channel: Box<dyn ApprovalChannel>,
    posted: BTreeMap<RequestId, Vec<MessageRef>>,
    events: mpsc::UnboundedReceiver<RequestEvent>,
}

impl Notifier {
    pub fn new(
        policy: SharedPolicy,
        channel: Box<dyn ApprovalChannel>,
        events: mpsc::UnboundedReceiver<RequestEvent>,
    ) -> Self {
        Self {
            policy,
            channel,
            posted: BTreeMap::new(),
            events,
        }
    }

    /// Remembers posts made before, typically restored from the store, so that their
    /// requests can still be updated.
    pub fn with_posted(mut self, posted: BTreeMap<RequestId, Vec<MessageRef>>) -> Self {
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
        // The view and the recipients are taken under the lock; the channel is called outside it.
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
            // Events are handled after the fact, and the definitions may have changed in
            // between. A request is the environment's under the owner it was made under: one
            // made when the name was someone else's is none of the present approvers' to
            // hear of, and they could not decide it either.
            if !policy.is_request_of(environment, request) {
                warn!(request = %id, environment = %request.environment, "the environment passed to another owner before the request was posted; not posting it");
                return;
            }
            let approvers = policy.approvers(environment);
            if approvers.is_empty() {
                warn!(request = %id, environment = %request.environment, "nobody can approve this request; not posting it");
                return;
            }
            let mut recipients = Vec::new();
            for approver in approvers {
                match policy.contact(approver, self.channel.name()) {
                    Some(contact) => recipients.push((Recipient::new(contact), approver.clone())),
                    None => {
                        debug!(request = %id, %approver, channel = self.channel.name(), "approver has no contact on the channel")
                    }
                }
            }
            if recipients.is_empty() {
                warn!(request = %id, environment = %request.environment, channel = self.channel.name(), "none of the approvers has a contact on the channel; not posting");
                return;
            }
            (recipients, request_view(&policy, request))
        };
        let (recipients, view) = prepared;
        for (recipient, approver) in recipients {
            match self.channel.post(&recipient, &view).await {
                Ok(message) => {
                    info!(request = %id, %approver, %recipient, %message, "request posted to an approver");
                    let record = ChannelPost {
                        channel: self.channel.name().to_owned(),
                        recipient: recipient.to_string(),
                        message: message.to_string(),
                    };
                    if let Err(error) = read(&self.policy).store().add_channel_post(&id, &record) {
                        warn!(request = %id, %error, "could not save where the request was posted; it cannot be updated after a restart");
                    }
                    self.posted.entry(id.clone()).or_default().push(message);
                }
                Err(error) => {
                    warn!(request = %id, %recipient, %error, "could not post the request")
                }
            }
        }
    }

    async fn update(&mut self, id: RequestId) {
        let Some(messages) = self.posted.get(&id) else {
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
        for message in messages {
            match self.channel.update(message, &view).await {
                Ok(()) => debug!(request = %id, %message, "post updated"),
                Err(error) => warn!(request = %id, %message, %error, "could not update the post"),
            }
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
            vec![Permission::domain(DomainMatcher::Suffix(
                DomainName::parse("prod.example.net").unwrap(),
            ))],
        );
        let attachment = Attachment {
            granted: Vec::new(),
            requestable: vec![PermissionSetId::new("prod").unwrap()],
            selectable: Vec::new(),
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
        let (notifications, events) = super::channel();
        let notifier = Notifier::new(policy.clone(), Box::new(channel), events);
        (notifications, notifier, policy)
    }

    /// Group `infra` (members alice, bob and carol) owns `shared`; alice and bob have contacts.
    fn group_notifier(channel: FakeChannel) -> (Notifications, Notifier, SharedPolicy) {
        use mondenkind_core::GroupId;
        let prod = PermissionSet::new(
            PermissionSetId::new("prod").unwrap(),
            vec![Permission::domain(DomainMatcher::Suffix(
                DomainName::parse("prod.example.net").unwrap(),
            ))],
        );
        let none = Attachment::default();
        let policy = Policy::build(
            vec![prod],
            BTreeMap::from([
                (Principal::User(user("alice")), none.clone()),
                (Principal::User(user("bob")), none.clone()),
                (Principal::User(user("carol")), none),
                (
                    Principal::Group(GroupId::new("infra").unwrap()),
                    Attachment {
                        granted: Vec::new(),
                        requestable: vec![PermissionSetId::new("prod").unwrap()],
                        selectable: Vec::new(),
                    },
                ),
            ]),
            vec![IsolatedEnvironment::new(
                EnvironmentId::new("shared").unwrap(),
                Principal::Group(GroupId::new("infra").unwrap()),
            )],
            BTreeMap::new(),
            BTreeMap::from([(
                GroupId::new("infra").unwrap(),
                [user("alice"), user("bob"), user("carol")]
                    .into_iter()
                    .collect(),
            )]),
            BTreeMap::new(),
        )
        .unwrap();
        let mut definitions = mondenkind_store::Definitions::default();
        for (name, contact) in [("alice", "D0ALICE"), ("bob", "D0BOB")] {
            definitions.contacts.insert(
                user(name),
                BTreeMap::from([("fake".to_owned(), contact.to_owned())]),
            );
        }
        let policy = crate::state::shared_in_memory_with(policy, definitions);
        let (notifications, events) = super::channel();
        let notifier = Notifier::new(policy.clone(), Box::new(channel), events);
        (notifications, notifier, policy)
    }

    #[tokio::test]
    async fn every_member_with_a_contact_is_posted_to_and_updated() {
        let channel = FakeChannel::default();
        let (notifications, mut notifier, policy) = group_notifier(channel.clone());
        let id = submit(&policy, "r2", "shared");

        notifications.submitted(&id);
        let event = notifier.events.recv().await.unwrap();
        notifier.handle(event).await;
        crate::state::write(&policy)
            .approve_request(
                &id,
                &user("bob"),
                Timestamp::now(),
                None,
                mondenkind_store::Via::Slack,
            )
            .unwrap();
        notifications.changed(&id);
        drop(notifications);
        notifier.run().await;

        let post = |to: &str| Call::Post {
            to: to.into(),
            request: "r2".into(),
            state: "pending".into(),
        };
        let update = |message: &str| Call::Update {
            message: message.into(),
            request: "r2".into(),
            state: "approved".into(),
        };
        assert_eq!(
            *channel.calls.lock().unwrap(),
            vec![
                post("D0ALICE"),
                post("D0BOB"),
                update("D0ALICE:r2"),
                update("D0BOB:r2"),
            ]
        );
        let posts = read(&policy).store().channel_posts().unwrap();
        let recipients: Vec<&str> = posts[&id].iter().map(|p| p.recipient.as_str()).collect();
        assert_eq!(recipients, ["D0ALICE", "D0BOB"]);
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
            .deny_request(
                &id,
                &user("alice"),
                Timestamp::now(),
                None,
                mondenkind_store::Via::Slack,
            )
            .unwrap();
        notifications.changed(&id);
        drop(notifications);
        notifier.run().await;

        assert_eq!(
            read(&policy).store().channel_posts().unwrap(),
            BTreeMap::from([(
                id,
                vec![ChannelPost {
                    channel: "fake".into(),
                    recipient: "D0ALICE".into(),
                    message: "D0ALICE:r1".into()
                }]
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
    async fn a_request_is_not_posted_to_whoever_has_the_name_by_then() {
        let channel = FakeChannel::default();
        let (notifications, mut notifier, policy) = notifier(channel.clone());
        let id = submit(&policy, "r4", "dev");
        notifications.submitted(&id);

        // Before the notifier gets to it, the name `dev` becomes an environment of bob's,
        // who is reached on the channel as well.
        let prod = PermissionSetId::new("prod").unwrap();
        let attachment = Attachment {
            granted: Vec::new(),
            requestable: vec![prod.clone()],
            selectable: Vec::new(),
        };
        let bobs = |id: &str| {
            IsolatedEnvironment::new(
                EnvironmentId::new(id).unwrap(),
                Principal::User(user("bob")),
            )
        };
        let mut definitions = mondenkind_store::Definitions {
            permission_sets: vec![PermissionSet::new(prod, Vec::new())],
            attachments: BTreeMap::from([
                (Principal::User(user("alice")), attachment.clone()),
                (Principal::User(user("bob")), attachment),
            ]),
            environments: vec![bobs("dev"), bobs("other")],
            ..Default::default()
        };
        for (name, contact) in [("alice", "D0ALICE"), ("bob", "D0BOB")] {
            definitions.contacts.insert(
                user(name),
                BTreeMap::from([("fake".to_owned(), contact.to_owned())]),
            );
        }
        crate::state::write(&policy)
            .replace_definitions(definitions, mondenkind_store::Via::AdminOperator, None)
            .unwrap();

        // What alice's environment asked is none of bob's to hear of, and alice no longer
        // decides for the name.
        let event = notifier.events.recv().await.unwrap();
        notifier.handle(event).await;
        assert!(channel.calls.lock().unwrap().is_empty());
        assert!(notifier.posted.is_empty());
        assert!(read(&policy).store().channel_posts().unwrap().is_empty());

        // What bob's own asks reaches him.
        let mine = submit(&policy, "r5", "dev");
        notifier.handle(RequestEvent::Submitted(mine)).await;
        assert_eq!(
            *channel.calls.lock().unwrap(),
            vec![Call::Post {
                to: "D0BOB".into(),
                request: "r5".into(),
                state: "pending".into()
            }]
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
