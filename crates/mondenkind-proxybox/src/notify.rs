//! Keeps approvers informed over an [`ApprovalChannel`].
//!
//! Request handling never waits for the channel: the places that change requests (the API, the
//! expiry sweep) drop a [`RequestEvent`] into [`Notifications`] and move on. A [`Notifier`] task
//! turns the events into posts and updates, in order, and only ever logs when the channel fails.
//! Decisions made in the channel itself are not events; the channel updates its own message from
//! the result it gets back from the handler.

use std::collections::BTreeMap;

use mondenkind_approval::{ApprovalChannel, MessageRef, Recipient};
use mondenkind_core::{Principal, RequestId};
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
///
/// A group may name a place for the requests of the environments it owns. Such a request
/// is posted there once and to no member; who may decide it does not change by that, the
/// place only says where it is read. When the place cannot be posted to, the members are
/// told one by one as if the group named none: a request nobody hears of would wait until
/// it expires.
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
            // The place is the owning group's. A group the environment only draws on
            // decides nothing for it, and its place is not where these requests go.
            let place = match &environment.owner {
                Principal::Group(group) => policy
                    .group_contact(group, self.channel.name())
                    .map(|contact| (Recipient::new(contact), group.clone())),
                Principal::User(_) => None,
            };
            let mut members = Vec::new();
            for approver in approvers {
                match policy.contact(approver, self.channel.name()) {
                    Some(contact) => members.push((Recipient::new(contact), approver.clone())),
                    None => {
                        debug!(request = %id, %approver, channel = self.channel.name(), "approver has no contact on the channel")
                    }
                }
            }
            if place.is_none() && members.is_empty() {
                warn!(request = %id, environment = %request.environment, channel = self.channel.name(), "none of the approvers has a contact on the channel; not posting");
                return;
            }
            (place, members, request_view(&policy, request))
        };
        let (place, members, view) = prepared;
        if let Some((recipient, group)) = place {
            match self.channel.post(&recipient, &view).await {
                Ok(message) => {
                    info!(request = %id, %group, %recipient, %message, "request posted where the group's requests go");
                    self.remember(&id, &recipient, message);
                    return;
                }
                Err(error) if members.is_empty() => {
                    warn!(request = %id, %group, %recipient, %error, channel = self.channel.name(), "could not post the request where the group's requests go, and none of its members has a contact on the channel; nobody is told of it");
                    return;
                }
                Err(error) => {
                    warn!(request = %id, %group, %recipient, %error, members = members.len(), "could not post the request where the group's requests go; posting to its members instead")
                }
            }
        }
        for (recipient, approver) in members {
            match self.channel.post(&recipient, &view).await {
                Ok(message) => {
                    info!(request = %id, %approver, %recipient, %message, "request posted to an approver");
                    self.remember(&id, &recipient, message);
                }
                Err(error) => {
                    warn!(request = %id, %recipient, %error, "could not post the request")
                }
            }
        }
    }

    /// Keeps where `id` was posted, here and in the store, so that the post is updated when
    /// the request changes, after a restart too.
    fn remember(&mut self, id: &RequestId, recipient: &Recipient, message: MessageRef) {
        let record = ChannelPost {
            channel: self.channel.name().to_owned(),
            recipient: recipient.to_string(),
            message: message.to_string(),
        };
        if let Err(error) = read(&self.policy).store().add_channel_post(id, &record) {
            warn!(request = %id, %error, "could not save where the request was posted; it cannot be updated after a restart");
        }
        self.posted.entry(id.clone()).or_default().push(message);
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

    /// Records calls; fails every call when `broken`, and a post to any of `refuses`. With
    /// a `room`, it shows a reason of at most so many bytes whole.
    #[derive(Clone, Default)]
    pub(crate) struct FakeChannel {
        pub(crate) calls: Arc<Mutex<Vec<Call>>>,
        pub(crate) broken: bool,
        pub(crate) refuses: Vec<String>,
        pub(crate) room: Option<usize>,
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

        fn fits(&self, request: &api::PermissionRequest) -> Result<(), String> {
            match self.room {
                Some(room) if request.reason.len() > room => Err(format!(
                    "the reason takes {} bytes, and at most {room} fit",
                    request.reason.len()
                )),
                _ => Ok(()),
            }
        }

        async fn post(
            &self,
            to: &Recipient,
            request: &api::PermissionRequest,
        ) -> Result<MessageRef, ChannelError> {
            if self.broken {
                return Err("slack is down".into());
            }
            if self.refuses.iter().any(|refused| refused == to.as_str()) {
                return Err("not_in_channel".into());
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
        group_notifier_at(channel, None, &[("alice", "D0ALICE"), ("bob", "D0BOB")])
    }

    /// As [`group_notifier`], with the place `infra` names for its requests, if it names
    /// one, and the contacts given. alice has an environment of her own besides, `mine`,
    /// which draws on `infra`.
    fn group_notifier_at(
        channel: FakeChannel,
        place: Option<&str>,
        contacts: &[(&str, &str)],
    ) -> (Notifications, Notifier, SharedPolicy) {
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
            vec![
                IsolatedEnvironment::new(
                    EnvironmentId::new("shared").unwrap(),
                    Principal::Group(GroupId::new("infra").unwrap()),
                ),
                IsolatedEnvironment {
                    additional_groups: [GroupId::new("infra").unwrap()].into(),
                    ..IsolatedEnvironment::new(
                        EnvironmentId::new("mine").unwrap(),
                        Principal::User(user("alice")),
                    )
                },
            ],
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
        for (name, contact) in contacts {
            definitions.contacts.insert(
                user(name),
                BTreeMap::from([("fake".to_owned(), (*contact).to_owned())]),
            );
        }
        if let Some(place) = place {
            definitions.group_contacts.insert(
                GroupId::new("infra").unwrap(),
                BTreeMap::from([("fake".to_owned(), place.to_owned())]),
            );
        }
        let policy = crate::state::shared_in_memory_with(policy, definitions);
        let (notifications, events) = super::channel();
        let notifier = Notifier::new(policy.clone(), Box::new(channel), events);
        (notifications, notifier, policy)
    }

    fn posted(to: &str, request: &str) -> Call {
        Call::Post {
            to: to.into(),
            request: request.into(),
            state: "pending".into(),
        }
    }

    /// Where the store says `id` was posted.
    fn recipients(policy: &SharedPolicy, id: &RequestId) -> Vec<String> {
        read(policy)
            .store()
            .channel_posts()
            .unwrap()
            .get(id)
            .map(|posts| posts.iter().map(|post| post.recipient.clone()).collect())
            .unwrap_or_default()
    }

    #[tokio::test]
    async fn a_groups_request_is_posted_once_where_the_group_says() {
        let channel = FakeChannel::default();
        let (notifications, mut notifier, policy) = group_notifier_at(
            channel.clone(),
            Some("C0INFRA"),
            &[("alice", "D0ALICE"), ("bob", "D0BOB")],
        );
        let id = submit(&policy, "r6", "shared");

        notifications.submitted(&id);
        let event = notifier.events.recv().await.unwrap();
        notifier.handle(event).await;
        // One post, in the place; alice and bob are reached on the channel and get none.
        assert_eq!(
            *channel.calls.lock().unwrap(),
            vec![posted("C0INFRA", "r6")]
        );
        assert_eq!(recipients(&policy, &id), ["C0INFRA"]);

        // A member decides, as a member does where there is no place; the one post says so.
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
        assert_eq!(
            *channel.calls.lock().unwrap(),
            vec![
                posted("C0INFRA", "r6"),
                Call::Update {
                    message: "C0INFRA:r6".into(),
                    request: "r6".into(),
                    state: "approved".into(),
                },
            ]
        );
    }

    #[tokio::test]
    async fn the_members_are_told_when_the_groups_place_cannot_be_posted_to() {
        let channel = FakeChannel {
            refuses: vec!["C0INFRA".into()],
            ..Default::default()
        };
        let (notifications, mut notifier, policy) = group_notifier_at(
            channel.clone(),
            Some("C0INFRA"),
            &[("alice", "D0ALICE"), ("bob", "D0BOB")],
        );
        let id = submit(&policy, "r7", "shared");

        notifications.submitted(&id);
        let event = notifier.events.recv().await.unwrap();
        notifier.handle(event).await;
        // As if the group named no place: the request is not left for nobody to hear of.
        assert_eq!(
            *channel.calls.lock().unwrap(),
            vec![posted("D0ALICE", "r7"), posted("D0BOB", "r7")]
        );
        assert_eq!(recipients(&policy, &id), ["D0ALICE", "D0BOB"]);

        // What was posted is what is updated; nothing is kept of the place.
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
        let updated: Vec<String> = channel
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter_map(|call| match call {
                Call::Update { message, .. } => Some(message.clone()),
                Call::Post { .. } => None,
            })
            .collect();
        assert_eq!(updated, ["D0ALICE:r7", "D0BOB:r7"]);
    }

    #[tokio::test]
    async fn a_groups_place_is_posted_to_though_no_member_is_reached_on_the_channel() {
        // Nobody has a contact: without a place there is nowhere to post ...
        let channel = FakeChannel::default();
        let (_notifications, mut notifier, policy) = group_notifier_at(channel.clone(), None, &[]);
        let id = submit(&policy, "r8", "shared");
        notifier.handle(RequestEvent::Submitted(id.clone())).await;
        assert!(channel.calls.lock().unwrap().is_empty());
        assert!(recipients(&policy, &id).is_empty());

        // ... and with one the request is read there, and decided some other way.
        let channel = FakeChannel::default();
        let (_notifications, mut notifier, policy) =
            group_notifier_at(channel.clone(), Some("C0INFRA"), &[]);
        let id = submit(&policy, "r8", "shared");
        notifier.handle(RequestEvent::Submitted(id.clone())).await;
        assert_eq!(
            *channel.calls.lock().unwrap(),
            vec![posted("C0INFRA", "r8")]
        );
        assert_eq!(recipients(&policy, &id), ["C0INFRA"]);

        // A place that cannot be posted to, and no member to tell: nothing is posted, and
        // nothing is remembered as posted.
        let channel = FakeChannel {
            refuses: vec!["C0INFRA".into()],
            ..Default::default()
        };
        let (_notifications, mut notifier, policy) =
            group_notifier_at(channel.clone(), Some("C0INFRA"), &[]);
        let id = submit(&policy, "r8", "shared");
        notifier.handle(RequestEvent::Submitted(id.clone())).await;
        notifier.handle(RequestEvent::Changed(id.clone())).await;
        assert!(channel.calls.lock().unwrap().is_empty());
        assert!(notifier.posted.is_empty());
        assert!(recipients(&policy, &id).is_empty());
    }

    #[tokio::test]
    async fn a_users_request_goes_to_the_user_whatever_group_the_environment_draws_on() {
        let channel = FakeChannel::default();
        let (_notifications, mut notifier, policy) = group_notifier_at(
            channel.clone(),
            Some("C0INFRA"),
            &[("alice", "D0ALICE"), ("bob", "D0BOB")],
        );
        // `mine` is alice's and draws on infra, which lends it the set it asks for. The
        // group decides nothing for it: alice does, and she alone hears of it.
        let id = submit(&policy, "r9", "mine");
        notifier.handle(RequestEvent::Submitted(id.clone())).await;
        assert_eq!(
            *channel.calls.lock().unwrap(),
            vec![posted("D0ALICE", "r9")]
        );
        assert_eq!(recipients(&policy, &id), ["D0ALICE"]);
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
    async fn a_request_kept_from_before_durations_had_a_limit_is_posted() {
        let channel = FakeChannel::default();
        let (notifications, notifier, policy) = notifier(channel.clone());
        // As a store may hold one: asked for longer than a span holds, which no request made
        // now is. Showing it used to end the notifier, and ProxyBox with it.
        let old = RequestId::new("r6").unwrap();
        crate::state::write(&policy)
            .submit_request(
                PermissionRequest::new(
                    old.clone(),
                    EnvironmentId::new("dev").unwrap(),
                    vec![RequestedItem::Set(PermissionSetId::new("prod").unwrap())],
                    "deploy",
                    Some(jiff::SignedDuration::MAX),
                    Timestamp::now(),
                )
                .unwrap(),
            )
            .unwrap();
        notifications.submitted(&old);
        let next = submit(&policy, "r7", "dev");
        notifications.submitted(&next);
        drop(notifications);
        notifier.run().await;

        let posted = |request: &str| Call::Post {
            to: "D0ALICE".into(),
            request: request.into(),
            state: "pending".into(),
        };
        assert_eq!(
            *channel.calls.lock().unwrap(),
            vec![posted("r6"), posted("r7")]
        );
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
