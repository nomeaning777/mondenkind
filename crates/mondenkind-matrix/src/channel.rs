//! The approval channel: posts requests to approvers and turns their reactions and replies into
//! decisions.
//!
//! One [`MatrixChannel`] serves both directions. As an [`ApprovalChannel`] it posts a request,
//! puts ✅ and ❌ under it for approvers to tap, and edits the post when the request changes.
//! Inbound, it is handed what each sync brought from a room ([`RoomUpdate`]), takes the
//! reactions and replies to its posts in the order of the room's timeline, asks the
//! [`DecisionHandler`] to decide, and reflects the result: on success the post is edited to say
//! how the request ended and the bot's reactions are taken back; on failure the approver is
//! answered in a notice that mentions them alone.
//!
//! A sync brings a room's latest events only, up to a limit; when there were more, it says so,
//! and the events it left out are fetched before anything the sync brought is handled
//! ([`MatrixChannel::prepare_all`]). So a decision made while ProxyBox was down is taken however
//! much was said in the room after it, and before any later one.
//!
//! Everything that talks to the homeserver is behind [`Matrix`], so that the flow can be tested
//! without one.
//!
//! The channel knows its posts by their events: those it made, and those ProxyBox kept from
//! before a restart ([`MatrixChannel::with_posted`]). A reaction or a reply is acted on only
//! when it is to one of them.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use matrix_sdk::ruma::events::Mentions;
use matrix_sdk::ruma::events::relation::{InReplyTo, Reply, Thread};
use matrix_sdk::ruma::events::room::message::{
    Relation, ReplacementMetadata, RoomMessageEventContent,
};
use matrix_sdk::ruma::{
    EventId, OwnedEventId, OwnedRoomId, OwnedTransactionId, OwnedUserId, RoomId, UserId,
};
use mondenkind_api::{ErrorCode, PermissionRequest, RequestState};
use mondenkind_approval::{
    Action, Actor, ApprovalChannel, ChannelError, Decision, DecisionError, DecisionHandler,
    MessageRef, Recipient,
};
use sha2::{Digest, Sha256};
use tracing::{debug, info, warn};

use crate::inbound::Inbound;
use crate::post::Post;
use crate::render::{APPROVE, DENY, Message, escape, fits, offers_approve, render};
use crate::reply::{self, Command, Expiry, Reaction};

/// The channel's name in records of where requests were posted, and of contacts.
pub const CHANNEL_NAME: &str = "matrix";

/// What the channel asks of the homeserver: a thin layer over the SDK.
#[async_trait]
pub trait Matrix: Send + Sync + 'static {
    /// Who the bot is, once it is logged in. Its own events are not decisions.
    fn me(&self) -> Option<OwnedUserId>;

    /// The room to post in for `to`, which is encrypted: the direct chat with a user (`@…`),
    /// made when there is none, or the room named (`!…`).
    async fn room_for(&self, to: &Recipient) -> Result<OwnedRoomId, ChannelError>;

    /// Sends a message; `txn` makes sending it again send nothing new.
    async fn send(
        &self,
        room: &RoomId,
        content: RoomMessageEventContent,
        txn: Option<OwnedTransactionId>,
    ) -> Result<OwnedEventId, ChannelError>;

    /// Replaces what `event` says with `message` (`m.replace`).
    async fn edit(
        &self,
        room: &RoomId,
        event: &EventId,
        message: &Message,
    ) -> Result<(), ChannelError>;

    /// Reacts to `event` with `key`.
    async fn react(
        &self,
        room: &RoomId,
        event: &EventId,
        key: &str,
        txn: OwnedTransactionId,
    ) -> Result<OwnedEventId, ChannelError>;

    /// Takes back an event of the bot's.
    async fn redact(&self, room: &RoomId, event: &EventId) -> Result<(), ChannelError>;

    /// A page of `room`'s events before `from`, newest first, going back no further than `to`:
    /// those the channel may act on, and where the next page starts, if there is one.
    async fn history(
        &self,
        room: &RoomId,
        from: &str,
        to: &str,
    ) -> Result<HistoryPage, ChannelError>;
}

/// A page of a room's history: the events the channel may act on, newest first, and where
/// the next page starts, if there is one.
pub type HistoryPage = (Vec<Inbound>, Option<String>);

/// What a sync brought from a room, for the channel to act on.
#[derive(Clone, Debug)]
pub struct RoomUpdate {
    pub room: OwnedRoomId,
    /// The events the sync left out, when there were more than it brings.
    pub gap: Option<Gap>,
    /// The events it brought that the channel may act on, in the timeline's order.
    pub events: Vec<Inbound>,
}

/// What a sync brought from a room, with what it left out fetched: ready to be handled, in the
/// timeline's order. Only [`MatrixChannel::prepare_all`] makes one.
#[derive(Clone, Debug)]
pub struct Prepared {
    room: OwnedRoomId,
    events: Vec<Inbound>,
}

/// Where the events a sync left out are: back from the start of what it brought (its
/// `prev_batch`) to where the sync before ended (its `since`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Gap {
    pub from: String,
    pub to: String,
}

/// The content of an edit of a post: `message` in place of what it said. It mentions nobody,
/// as the post does not.
pub fn edit_content(event: &EventId, message: &Message) -> RoomMessageEventContent {
    message.content().make_replacement(ReplacementMetadata::new(
        event.to_owned(),
        Some(Mentions::new()),
    ))
}

/// A notice to `to` about a post, mentioning them and nobody else: a reply to the post, or,
/// when they wrote in the post's thread, a reply to what they wrote there.
pub fn notice_content(
    post: &EventId,
    to: &UserId,
    in_thread: Option<&EventId>,
    text: &str,
) -> RoomMessageEventContent {
    let body = format!("{to}: {text}");
    let html = format!(
        "<a href=\"{}\">{}</a>: {}",
        escape(&to.matrix_to_uri().to_string()),
        escape(to.as_str()),
        escape(text)
    );
    let mut content = RoomMessageEventContent::notice_html(body, html);
    content.mentions = Some(Mentions::with_user_ids([to.to_owned()]));
    content.relates_to = Some(match in_thread {
        None => Relation::Reply(Reply::new(InReplyTo::new(post.to_owned()))),
        Some(reply) => Relation::Thread(Thread::reply(post.to_owned(), reply.to_owned())),
    });
    content
}

/// What a notice says when a reply could not be decrypted.
pub const UNDECRYPTABLE: &str = "Your reply could not be read here: it could not be decrypted. \
                                 React \u{2705} or \u{274c} to the request instead.";

/// How many events the channel remembers having handled, so that one fetched twice is handled
/// once.
const SEEN: usize = 10_000;

/// A post the channel knows.
#[derive(Clone, Debug)]
struct Entry {
    /// The request's id.
    request: String,
    post: Post,
    /// What the post says now, as far as the channel knows: an edit to the same is not sent.
    shown: Option<Message>,
    /// Whether the request is no longer pending.
    decided: bool,
    /// The bot's reactions under the post that were taken back.
    taken_back: HashSet<OwnedEventId>,
}

impl Entry {
    fn new(request: String, post: Post, decided: bool) -> Self {
        Self {
            request,
            post,
            shown: None,
            decided,
            taken_back: HashSet::new(),
        }
    }

    /// Learns the bot's reactions from `post`, as another record of the same post has them.
    fn learn(&mut self, post: &Post) {
        if self.post.approve.is_none() {
            self.post.approve.clone_from(&post.approve);
        }
        if self.post.deny.is_none() {
            self.post.deny.clone_from(&post.deny);
        }
    }
}

/// The events handled lately.
#[derive(Default)]
struct Seen {
    events: HashSet<OwnedEventId>,
    order: VecDeque<OwnedEventId>,
}

/// Posts to approvers and handles their reactions and replies.
pub struct MatrixChannel<H, M> {
    inner: Arc<Inner<H, M>>,
}

struct Inner<H, M> {
    matrix: M,
    handler: H,
    /// The posts, by their events.
    posts: Mutex<HashMap<OwnedEventId, Entry>>,
    seen: Mutex<Seen>,
}

impl<H, M> Clone for MatrixChannel<H, M> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<H: DecisionHandler, M: Matrix> MatrixChannel<H, M> {
    pub fn new(matrix: M, handler: H) -> Self {
        Self {
            inner: Arc::new(Inner {
                matrix,
                handler,
                posts: Mutex::new(HashMap::new()),
                seen: Mutex::new(Seen::default()),
            }),
        }
    }

    /// Knows the posts made before, as ProxyBox kept them: request ids, and where each was
    /// posted. References this channel cannot read are left out, and said so.
    pub fn with_posted(self, posted: impl IntoIterator<Item = (String, MessageRef)>) -> Self {
        {
            let mut posts = self.posts();
            for (request, message) in posted {
                match Post::from_ref(&message) {
                    Ok(post) => {
                        posts.insert(post.event.clone(), Entry::new(request, post, false));
                    }
                    Err(error) => {
                        warn!(%request, %message, %error, "not a Matrix post; reactions and replies to it are not known")
                    }
                }
            }
        }
        self
    }

    pub fn matrix(&self) -> &M {
        &self.inner.matrix
    }

    fn posts(&self) -> std::sync::MutexGuard<'_, HashMap<OwnedEventId, Entry>> {
        self.inner
            .posts
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The post `target` is, in `room`.
    fn find(&self, room: &RoomId, target: &EventId) -> Option<Entry> {
        self.posts()
            .get(target)
            .filter(|entry| entry.post.room == room)
            .cloned()
    }

    fn is_me(&self, sender: &UserId) -> bool {
        self.inner.matrix.me().as_deref() == Some(sender)
    }

    /// Whether `event` is seen for the first time, and remembers it.
    fn first_sight(&self, event: &EventId) -> bool {
        let mut seen = self
            .inner
            .seen
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !seen.events.insert(event.to_owned()) {
            return false;
        }
        seen.order.push_back(event.to_owned());
        if seen.order.len() > SEEN
            && let Some(oldest) = seen.order.pop_front()
        {
            seen.events.remove(&oldest);
        }
        true
    }

    // ---- outbound ----

    /// Edits `post` to show `request` as it stands and, once the request is decided, takes the
    /// bot's reactions back. What the post already says is not sent again.
    async fn show(&self, post: &Post, request: &PermissionRequest) -> Result<(), ChannelError> {
        let message = render(request);
        let decided = !matches!(request.state, RequestState::Pending);
        let edit = {
            let mut posts = self.posts();
            let entry = posts
                .entry(post.event.clone())
                .or_insert_with(|| Entry::new(request.id.clone(), post.clone(), decided));
            entry.learn(post);
            entry.decided |= decided;
            let edit = entry.shown.as_ref() != Some(&message);
            if edit {
                entry.shown = Some(message.clone());
            }
            edit
        };
        let mut result = Ok(());
        if edit
            && let Err(error) = self
                .inner
                .matrix
                .edit(&post.room, &post.event, &message)
                .await
        {
            // Not shown after all: the next update tries again.
            if let Some(entry) = self.posts().get_mut(&post.event) {
                entry.shown = None;
            }
            result = Err(error);
        }
        self.take_back(&post.event).await;
        result
    }

    /// Takes back the bot's reactions under the post `event`, once its request is decided:
    /// those not taken back yet. One that could not be is tried again with the next update.
    async fn take_back(&self, event: &EventId) {
        let (request, room, reactions) = {
            let posts = self.posts();
            let Some(entry) = posts.get(event).filter(|entry| entry.decided) else {
                return;
            };
            let reactions: Vec<OwnedEventId> = entry
                .post
                .reactions()
                .filter(|reaction| !entry.taken_back.contains(*reaction))
                .cloned()
                .collect();
            (entry.request.clone(), entry.post.room.clone(), reactions)
        };
        for reaction in reactions {
            match self.inner.matrix.redact(&room, &reaction).await {
                Ok(()) => {
                    if let Some(entry) = self.posts().get_mut(event) {
                        entry.taken_back.insert(reaction);
                    }
                }
                Err(error) => {
                    warn!(%request, %room, %reaction, %error, "could not take back a reaction under the request")
                }
            }
        }
    }

    // ---- inbound ----

    /// Prepares what a sync brought, as [`prepare`](Self::prepare) does, and while what it
    /// left out cannot be fetched, fetches it again after `pause(failures)`: nothing of the
    /// sync is handed over before all of it can be, so no later decision is taken before an
    /// earlier one. The sync itself is not done again, which the SDK would take as nothing new.
    pub async fn prepare_all(
        &self,
        updates: Vec<RoomUpdate>,
        pause: impl Fn(u32) -> Duration,
    ) -> Vec<Prepared> {
        let mut failures = 0;
        loop {
            match self.prepare(updates.clone()).await {
                Ok(prepared) => return prepared,
                Err(error) => {
                    failures += 1;
                    let pause = pause(failures);
                    warn!(%error, retry_in = ?pause, "could not fetch what a sync left out of a room requests were posted in; fetching it again");
                    tokio::time::sleep(pause).await;
                }
            }
        }
    }

    /// Fetches what a sync left out of the rooms it brought events of, for each room that a
    /// request was posted in: what the sync left out of other rooms cannot decide one, and is
    /// not fetched (so it is with a room the bot has just joined). All or nothing: when one
    /// room's cannot be fetched, none of the sync is prepared.
    async fn prepare(&self, updates: Vec<RoomUpdate>) -> Result<Vec<Prepared>, ChannelError> {
        let mut prepared = Vec::with_capacity(updates.len());
        for RoomUpdate { room, gap, events } in updates {
            let events = match gap.filter(|_| self.has_posts(&room)) {
                None => events,
                Some(gap) => {
                    info!(%room, "fetching what a sync left out of a room requests were posted in");
                    let mut all = self.left_out(&room, &gap).await?;
                    debug!(%room, events = all.len(), "fetched what a sync left out");
                    all.extend(events);
                    all
                }
            };
            prepared.push(Prepared { room, events });
        }
        Ok(prepared)
    }

    /// Handles what a sync brought from a room, what it left out included, one event after the
    /// other in the order of the room's timeline. An event that comes twice is handled once.
    pub async fn receive(&self, prepared: Prepared) {
        let Prepared { room, events } = prepared;
        for inbound in events {
            if self.first_sight(inbound.event()) {
                self.handle(&room, inbound).await;
            }
        }
    }

    /// Whether a request was posted in `room`.
    fn has_posts(&self, room: &RoomId) -> bool {
        self.posts().values().any(|entry| entry.post.room == room)
    }

    /// The events of `room` in `gap` that the channel may act on, oldest first.
    async fn left_out(&self, room: &RoomId, gap: &Gap) -> Result<Vec<Inbound>, ChannelError> {
        let mut from = gap.from.clone();
        let mut events = Vec::new();
        loop {
            let (page, next) = self.inner.matrix.history(room, &from, &gap.to).await?;
            debug!(%room, %from, events = page.len(), ?next, "a page of what a sync left out");
            events.extend(page);
            match next {
                Some(next) if next != from => from = next,
                _ => break,
            }
        }
        events.reverse();
        Ok(events)
    }

    /// Acts on one event of `room`.
    pub async fn handle(&self, room: &RoomId, inbound: Inbound) {
        match inbound {
            Inbound::Reaction {
                sender,
                target,
                key,
                ..
            } => self.on_reaction(room, &sender, &target, &key).await,
            Inbound::Reply {
                sender,
                event,
                target,
                in_thread,
                body,
            } => {
                self.on_reply(room, &sender, &event, &target, in_thread, &body)
                    .await
            }
            Inbound::Undecryptable {
                sender,
                event,
                target,
                in_thread,
            } => {
                self.on_undecryptable_reply(room, &sender, &event, &target, in_thread)
                    .await
            }
        }
    }

    /// A reaction `key` by `sender` to `target`, in `room`.
    async fn on_reaction(&self, room: &RoomId, sender: &UserId, target: &EventId, key: &str) {
        if self.is_me(sender) {
            return;
        }
        let Some(reaction) = Reaction::of(key) else {
            return;
        };
        let Some(entry) = self.find(room, target) else {
            return;
        };
        // A decided request is not decided again; nobody needs telling.
        if entry.decided {
            debug!(request = %entry.request, %sender, "reaction to a decided request; ignoring");
            return;
        }
        let action = match reaction {
            Reaction::Approve if entry.post.partial => {
                info!(request = %entry.request, %sender, "approval of a request not shown whole refused");
                return self
                    .notice(&entry, sender, None, &not_whole(&entry.request))
                    .await;
            }
            Reaction::Approve => Action::Approve {
                expires_in: entry.post.requested_for,
            },
            Reaction::Deny => Action::Deny { reason: None },
        };
        match self.decide(&entry, sender, action).await {
            Ok(()) => {}
            Err(DecisionError::Refused(error)) if error.code == ErrorCode::NotPending => {
                debug!(request = %entry.request, %sender, "reaction to a request no longer pending; ignoring");
            }
            Err(error) => self.notice(&entry, sender, None, &error.to_string()).await,
        }
    }

    /// A reply by `sender` to `target`, in `room`: `event`, saying `body`. `in_thread` when it
    /// was written in the thread of `target`.
    async fn on_reply(
        &self,
        room: &RoomId,
        sender: &UserId,
        event: &EventId,
        target: &EventId,
        in_thread: bool,
        body: &str,
    ) {
        if self.is_me(sender) {
            return;
        }
        let Some(entry) = self.find(room, target) else {
            return;
        };
        let thread = in_thread.then_some(event);
        let command = match reply::parse(body) {
            reply::Reply::Conversation => return,
            reply::Reply::Invalid(text) => {
                info!(request = %entry.request, %sender, "reply with a command written wrong");
                return self.notice(&entry, sender, thread, &text).await;
            }
            reply::Reply::Command(command) => command,
        };
        if entry.decided {
            return self
                .notice(&entry, sender, thread, &no_longer_pending(&entry.request))
                .await;
        }
        let action = match command {
            Command::Approve(_) if entry.post.partial => {
                info!(request = %entry.request, %sender, "approval of a request not shown whole refused");
                return self
                    .notice(&entry, sender, thread, &not_whole(&entry.request))
                    .await;
            }
            Command::Approve(Expiry::AsRequested) => Action::Approve {
                expires_in: entry.post.requested_for,
            },
            Command::Approve(Expiry::Never) => Action::Approve { expires_in: None },
            Command::Approve(Expiry::For(span)) => Action::Approve {
                expires_in: Some(span),
            },
            Command::Deny(reason) => Action::Deny { reason },
        };
        match self.decide(&entry, sender, action).await {
            Ok(()) => {}
            Err(DecisionError::Refused(error)) if error.code == ErrorCode::NotPending => {
                self.notice(&entry, sender, thread, &no_longer_pending(&entry.request))
                    .await
            }
            Err(error) => {
                self.notice(&entry, sender, thread, &error.to_string())
                    .await
            }
        }
    }

    /// A reply by `sender` to `target`, in `room`, that could not be decrypted: `event`.
    /// What it says is not known, and nothing of it is logged.
    async fn on_undecryptable_reply(
        &self,
        room: &RoomId,
        sender: &UserId,
        event: &EventId,
        target: &EventId,
        in_thread: bool,
    ) {
        if self.is_me(sender) {
            return;
        }
        let Some(entry) = self.find(room, target) else {
            return;
        };
        warn!(request = %entry.request, %room, %sender, %event, "a reply to a request could not be decrypted");
        self.notice(&entry, sender, in_thread.then_some(event), UNDECRYPTABLE)
            .await;
    }

    /// Applies a decision and, if it took, edits the post to say so.
    async fn decide(
        &self,
        entry: &Entry,
        sender: &UserId,
        action: Action,
    ) -> Result<(), DecisionError> {
        let decision = Decision {
            request: entry.request.clone(),
            actor: Actor::new(sender.as_str()),
            action,
        };
        match self.inner.handler.decide(decision).await {
            Ok(view) => {
                info!(request = %entry.request, %sender, "decided from Matrix");
                if let Err(error) = self.show(&entry.post, &view).await {
                    warn!(request = %entry.request, %error, "could not edit the request's post");
                }
                Ok(())
            }
            Err(error) => {
                info!(request = %entry.request, %sender, %error, "decision from Matrix refused");
                Err(error)
            }
        }
    }

    /// Answers `to` about `entry`'s post, in a notice everyone in the room reads.
    async fn notice(&self, entry: &Entry, to: &UserId, in_thread: Option<&EventId>, text: &str) {
        let content = notice_content(&entry.post.event, to, in_thread, text);
        if let Err(error) = self
            .inner
            .matrix
            .send(&entry.post.room, content, None)
            .await
        {
            warn!(request = %entry.request, %to, %error, "could not answer in the room");
        }
    }
}

/// What a command to a request no longer pending is answered with.
fn no_longer_pending(request: &str) -> String {
    format!("Request {request} is no longer pending: it was decided already, or it ended.")
}

/// What an approval of a request whose post leaves part of it out is answered with.
fn not_whole(request: &str) -> String {
    format!(
        "Request {request} is longer than a message holds, and part of it is not shown here, so \
         it cannot be approved in Matrix. Deny it here, or decide it over the user API or the \
         admin API."
    )
}

/// A transaction id for what is sent about `request` to `to`: the same each time, so that a
/// post sent again is the post sent before.
fn transaction_id(request: &str, to: &Recipient, what: &str) -> OwnedTransactionId {
    let digest = Sha256::digest(to.as_str().as_bytes());
    let to: String = digest[..12].iter().map(|b| format!("{b:02x}")).collect();
    format!("mondenkind.{request}.{to}.{what}").into()
}

#[async_trait]
impl<H: DecisionHandler, M: Matrix> ApprovalChannel for MatrixChannel<H, M> {
    fn name(&self) -> &str {
        CHANNEL_NAME
    }

    fn fits(&self, request: &PermissionRequest) -> Result<(), String> {
        fits(request).map_err(|too_long| too_long.to_string())
    }

    async fn post(
        &self,
        to: &Recipient,
        request: &PermissionRequest,
    ) -> Result<MessageRef, ChannelError> {
        let matrix = &self.inner.matrix;
        let room = matrix.room_for(to).await?;
        let message = render(request);
        let event = matrix
            .send(
                &room,
                message.content(),
                Some(transaction_id(&request.id, to, "post")),
            )
            .await?;
        let pending = matches!(request.state, RequestState::Pending);
        let mut post = Post {
            room,
            event,
            approve: None,
            deny: None,
            requested_for: request.requested_for,
            partial: fits(request).is_err(),
        };
        // Known from now on: an approver may react before the bot has.
        {
            let mut entry = Entry::new(request.id.clone(), post.clone(), !pending);
            entry.shown = Some(message);
            self.posts().insert(post.event.clone(), entry);
        }
        // The reactions are for approvers to tap. Without them a request is still decided by
        // a reaction of one's own, or a reply.
        let react = async |key: &str, what: &str| match matrix
            .react(
                &post.room,
                &post.event,
                key,
                transaction_id(&request.id, to, what),
            )
            .await
        {
            Ok(event) => Some(event),
            Err(error) => {
                warn!(request = %request.id, %to, %error, "could not react to the request's post");
                None
            }
        };
        if pending && offers_approve(request) {
            post.approve = react(APPROVE, "approve").await;
        }
        if pending {
            post.deny = react(DENY, "deny").await;
        }
        if let Some(entry) = self.posts().get_mut(&post.event) {
            entry.learn(&post);
        }
        // Decided while the bot was reacting: its reactions go at once.
        self.take_back(&post.event).await;
        Ok(post.to_ref())
    }

    async fn update(
        &self,
        message: &MessageRef,
        request: &PermissionRequest,
    ) -> Result<(), ChannelError> {
        let post = Post::from_ref(message)
            .map_err(|error| format!("malformed message reference {message}: {error}"))?;
        self.show(&post, request).await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex as StdMutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    use jiff::Timestamp;
    use matrix_sdk::ruma::{OwnedRoomId, owned_event_id, owned_room_id, owned_user_id, user_id};
    use mondenkind_api::{self as api, RequestedItem};

    use super::*;

    /// What the fake homeserver was asked to do.
    #[derive(Clone, Debug, PartialEq)]
    enum Call {
        Send {
            room: String,
            content: serde_json::Value,
            txn: Option<String>,
        },
        Edit {
            event: String,
            body: String,
        },
        React {
            event: String,
            key: String,
            txn: String,
        },
        Redact {
            event: String,
        },
    }

    #[derive(Default)]
    struct Fake {
        calls: StdMutex<Vec<Call>>,
        counter: StdMutex<u32>,
        /// Fails every edit.
        broken_edits: bool,
        /// Fails every reaction.
        broken_reactions: bool,
        /// Fails every redaction, while set.
        broken_redactions: AtomicBool,
        /// Holds every reaction until a permit is given, once set.
        held_reactions: Option<tokio::sync::Semaphore>,
        /// The pages of history, by where they start.
        pages: StdMutex<HashMap<String, HistoryPage>>,
        /// How many pages were asked for.
        history_calls: std::sync::atomic::AtomicUsize,
        /// How many of the next pages asked for fail.
        history_failures: std::sync::atomic::AtomicUsize,
    }

    #[derive(Clone, Default)]
    struct FakeMatrix(Arc<Fake>);

    impl FakeMatrix {
        fn calls(&self) -> Vec<Call> {
            std::mem::take(&mut *self.0.calls.lock().unwrap())
        }

        fn next_event(&self) -> OwnedEventId {
            let mut counter = self.0.counter.lock().unwrap();
            *counter += 1;
            format!("$e{counter}").try_into().unwrap()
        }
    }

    #[async_trait]
    impl Matrix for FakeMatrix {
        fn me(&self) -> Option<OwnedUserId> {
            Some(owned_user_id!("@bot:example.org"))
        }

        async fn room_for(&self, to: &Recipient) -> Result<OwnedRoomId, ChannelError> {
            match to.as_str() {
                "@alice:example.org" => Ok(owned_room_id!("!dm-alice:example.org")),
                "!plain:example.org" => Err("room !plain:example.org is not encrypted".into()),
                other => Ok(other.try_into()?),
            }
        }

        async fn send(
            &self,
            room: &RoomId,
            content: RoomMessageEventContent,
            txn: Option<OwnedTransactionId>,
        ) -> Result<OwnedEventId, ChannelError> {
            self.0.calls.lock().unwrap().push(Call::Send {
                room: room.to_string(),
                content: serde_json::to_value(&content).unwrap(),
                txn: txn.map(|txn| txn.to_string()),
            });
            Ok(self.next_event())
        }

        async fn edit(
            &self,
            _room: &RoomId,
            event: &EventId,
            message: &Message,
        ) -> Result<(), ChannelError> {
            if self.0.broken_edits {
                return Err("edits fail".into());
            }
            self.0.calls.lock().unwrap().push(Call::Edit {
                event: event.to_string(),
                body: message.body.clone(),
            });
            Ok(())
        }

        async fn react(
            &self,
            _room: &RoomId,
            event: &EventId,
            key: &str,
            txn: OwnedTransactionId,
        ) -> Result<OwnedEventId, ChannelError> {
            if let Some(held) = &self.0.held_reactions {
                held.acquire().await.unwrap().forget();
            }
            if self.0.broken_reactions {
                return Err("reactions fail".into());
            }
            self.0.calls.lock().unwrap().push(Call::React {
                event: event.to_string(),
                key: key.to_owned(),
                txn: txn.to_string(),
            });
            Ok(self.next_event())
        }

        async fn redact(&self, _room: &RoomId, event: &EventId) -> Result<(), ChannelError> {
            if self.0.broken_redactions.load(Ordering::SeqCst) {
                return Err("redactions fail".into());
            }
            self.0.calls.lock().unwrap().push(Call::Redact {
                event: event.to_string(),
            });
            Ok(())
        }

        async fn history(
            &self,
            _room: &RoomId,
            from: &str,
            to: &str,
        ) -> Result<HistoryPage, ChannelError> {
            assert_eq!(to, "since");
            self.0.history_calls.fetch_add(1, Ordering::SeqCst);
            if self
                .0
                .history_failures
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok()
            {
                return Err("the homeserver did not answer".into());
            }
            Ok(self
                .0
                .pages
                .lock()
                .unwrap()
                .get(from)
                .cloned()
                .unwrap_or_default())
        }
    }

    /// Records decisions; answers with the next of `outcomes`, the last one again when they
    /// run out.
    struct FakeHandler {
        decisions: StdMutex<Vec<Decision>>,
        outcomes: StdMutex<Vec<Result<RequestState, DecisionError>>>,
    }

    impl DecisionHandler for FakeHandler {
        async fn decide(&self, decision: Decision) -> Result<PermissionRequest, DecisionError> {
            let id = decision.request.clone();
            self.decisions.lock().unwrap().push(decision);
            let mut outcomes = self.outcomes.lock().unwrap();
            let outcome = if outcomes.len() > 1 {
                outcomes.remove(0)
            } else {
                outcomes[0].clone()
            };
            outcome.map(|state| {
                let mut request = request();
                request.id = id;
                request.state = state;
                request
            })
        }
    }

    fn request() -> PermissionRequest {
        PermissionRequest {
            id: "r1".into(),
            environment: "dev".into(),
            owner: None,
            items: vec![RequestedItem::Set("prod".into())],
            reason: "deploy".into(),
            requested_for: Some("1h".parse().unwrap()),
            requested_at: Timestamp::UNIX_EPOCH,
            max_duration: Some("2h".parse().unwrap()),
            state: RequestState::Pending,
        }
    }

    fn approved() -> RequestState {
        RequestState::Approved {
            by: "alice".into(),
            at: Timestamp::UNIX_EPOCH,
            expires_at: None,
        }
    }

    fn refused(code: ErrorCode, message: &str) -> DecisionError {
        DecisionError::Refused(api::Error {
            code,
            message: message.into(),
        })
    }

    type Channel = MatrixChannel<FakeHandler, FakeMatrix>;

    fn channel_with(
        matrix: FakeMatrix,
        outcomes: Vec<Result<RequestState, DecisionError>>,
    ) -> Channel {
        MatrixChannel::new(
            matrix,
            FakeHandler {
                decisions: StdMutex::new(Vec::new()),
                outcomes: StdMutex::new(outcomes),
            },
        )
    }

    fn channel(outcomes: Vec<Result<RequestState, DecisionError>>) -> (Channel, FakeMatrix) {
        let matrix = FakeMatrix::default();
        (channel_with(matrix.clone(), outcomes), matrix)
    }

    fn decisions(channel: &Channel) -> Vec<Decision> {
        std::mem::take(&mut *channel.inner.handler.decisions.lock().unwrap())
    }

    /// Posts `request()` to alice and forgets the calls that made it.
    async fn posted(channel: &Channel, matrix: &FakeMatrix) -> Post {
        let message = channel
            .post(&Recipient::new("@alice:example.org"), &request())
            .await
            .unwrap();
        matrix.calls();
        Post::from_ref(&message).unwrap()
    }

    fn dm() -> OwnedRoomId {
        owned_room_id!("!dm-alice:example.org")
    }

    fn alice() -> OwnedUserId {
        owned_user_id!("@alice:example.org")
    }

    /// The notices among `calls`: who they mention, what they say, what they relate to.
    fn notices(calls: &[Call]) -> Vec<(serde_json::Value, String, serde_json::Value)> {
        calls
            .iter()
            .filter_map(|call| match call {
                Call::Send { content, .. } if content["msgtype"] == "m.notice" => Some((
                    content["m.mentions"].clone(),
                    content["body"].as_str().unwrap().to_owned(),
                    content["m.relates_to"].clone(),
                )),
                _ => None,
            })
            .collect()
    }

    #[tokio::test]
    async fn a_request_is_posted_with_the_reactions_that_decide_it() {
        let (channel, matrix) = channel(vec![Ok(approved())]);
        let message = channel
            .post(&Recipient::new("@alice:example.org"), &request())
            .await
            .unwrap();
        let calls = matrix.calls();
        let Call::Send { room, content, txn } = &calls[0] else {
            panic!("{calls:?}");
        };
        assert_eq!(room, "!dm-alice:example.org");
        assert_eq!(content["msgtype"], "m.text");
        assert_eq!(content["m.mentions"], serde_json::json!({}));
        assert!(
            content["body"]
                .as_str()
                .unwrap()
                .starts_with("Permission request from dev")
        );
        // The same each time for the same request and recipient, and another for another.
        let txn = txn.clone().unwrap();
        assert!(txn.starts_with("mondenkind.r1."), "{txn}");
        assert_eq!(
            transaction_id("r1", &Recipient::new("@alice:example.org"), "post").to_string(),
            txn
        );
        assert_ne!(
            transaction_id("r1", &Recipient::new("@bob:example.org"), "post").to_string(),
            txn
        );
        assert_eq!(
            calls[1..]
                .iter()
                .map(|call| match call {
                    Call::React { event, key, .. } => (event.clone(), key.clone()),
                    other => panic!("{other:?}"),
                })
                .collect::<Vec<_>>(),
            [
                ("$e1".to_owned(), "✅".to_owned()),
                ("$e1".to_owned(), "❌".to_owned())
            ]
        );
        assert_eq!(
            Post::from_ref(&message).unwrap(),
            Post {
                room: dm(),
                event: owned_event_id!("$e1"),
                approve: Some(owned_event_id!("$e2")),
                deny: Some(owned_event_id!("$e3")),
                requested_for: Some("1h".parse().unwrap()),
                partial: false,
            }
        );
    }

    #[tokio::test]
    async fn only_denying_is_offered_by_reaction_where_approving_as_requested_cannot_be() {
        let (channel, matrix) = channel(vec![Ok(approved())]);
        let mut long = request();
        long.requested_for = Some("3h".parse().unwrap());
        let message = channel
            .post(&Recipient::new("@alice:example.org"), &long)
            .await
            .unwrap();
        let keys: Vec<String> = matrix
            .calls()
            .into_iter()
            .filter_map(|call| match call {
                Call::React { key, .. } => Some(key),
                _ => None,
            })
            .collect();
        assert_eq!(keys, ["❌"]);
        assert_eq!(Post::from_ref(&message).unwrap().approve, None);

        // Nor for a request that declares a temporary secret.
        let mut secret = request();
        secret.items.push(RequestedItem::TemporarySecret {
            name: "temporary-t".into(),
            readable: true,
            inject: Vec::new(),
        });
        channel
            .post(&Recipient::new("@alice:example.org"), &secret)
            .await
            .unwrap();
        let keys: Vec<String> = matrix
            .calls()
            .into_iter()
            .filter_map(|call| match call {
                Call::React { key, .. } => Some(key),
                _ => None,
            })
            .collect();
        assert_eq!(keys, ["❌"]);
    }

    #[tokio::test]
    async fn a_post_whose_reactions_fail_still_stands() {
        let matrix = FakeMatrix(Arc::new(Fake {
            broken_reactions: true,
            ..Fake::default()
        }));
        let channel = channel_with(matrix.clone(), vec![Ok(approved())]);
        let message = channel
            .post(&Recipient::new("@alice:example.org"), &request())
            .await
            .unwrap();
        let post = Post::from_ref(&message).unwrap();
        assert_eq!((post.approve, post.deny), (None, None));
    }

    #[tokio::test]
    async fn posting_where_it_cannot_be_read_encrypted_fails() {
        let (channel, matrix) = channel(vec![Ok(approved())]);
        let error = channel
            .post(&Recipient::new("!plain:example.org"), &request())
            .await
            .unwrap_err();
        assert!(error.to_string().contains("not encrypted"), "{error}");
        assert!(matrix.calls().is_empty());
    }

    #[tokio::test]
    async fn a_reaction_decides_and_the_post_is_edited_and_its_reactions_taken_back() {
        let (channel, matrix) = channel(vec![Ok(approved())]);
        let post = posted(&channel, &matrix).await;
        channel
            .on_reaction(&dm(), &alice(), &post.event, "✅\u{fe0f}")
            .await;
        let made = decisions(&channel);
        assert_eq!(made.len(), 1);
        assert_eq!(made[0].request, "r1");
        assert_eq!(made[0].actor.as_str(), "@alice:example.org");
        assert!(matches!(
            made[0].action,
            Action::Approve { expires_in: Some(span) } if span.get_hours() == 1
        ));
        let calls = matrix.calls();
        assert!(
            matches!(&calls[0], Call::Edit { event, body } if event == "$e1" && body.contains("✅ Approved by alice")),
            "{calls:?}"
        );
        assert_eq!(
            calls[1..],
            [
                Call::Redact {
                    event: "$e2".into()
                },
                Call::Redact {
                    event: "$e3".into()
                }
            ]
        );

        // The update ProxyBox makes afterwards, for every post of the request, sends
        // nothing new for this one.
        let mut view = request();
        view.state = approved();
        channel.update(&post.to_ref(), &view).await.unwrap();
        assert!(matrix.calls().is_empty());

        // Reactions to the decided request change nothing, and are not answered.
        channel
            .on_reaction(
                &dm(),
                &owned_user_id!("@bob:example.org"),
                &post.event,
                "❌",
            )
            .await;
        assert!(decisions(&channel).is_empty());
        assert!(matrix.calls().is_empty());
    }

    #[tokio::test]
    async fn a_deny_reaction_denies_without_a_reason() {
        let (channel, matrix) = channel(vec![Ok(RequestState::Denied {
            by: "alice".into(),
            at: Timestamp::UNIX_EPOCH,
            denial_reason: None,
        })]);
        let post = posted(&channel, &matrix).await;
        channel
            .on_reaction(&dm(), &alice(), &post.event, "❌")
            .await;
        assert!(matches!(
            decisions(&channel)[0].action,
            Action::Deny { reason: None }
        ));
    }

    #[tokio::test]
    async fn other_reactions_other_events_other_rooms_and_the_bot_itself_are_ignored() {
        let (channel, matrix) = channel(vec![Ok(approved())]);
        let post = posted(&channel, &matrix).await;
        channel
            .on_reaction(&dm(), &alice(), &post.event, "👍")
            .await;
        channel
            .on_reaction(&dm(), &alice(), &owned_event_id!("$other"), "✅")
            .await;
        channel
            .on_reaction(
                &owned_room_id!("!elsewhere:example.org"),
                &alice(),
                &post.event,
                "✅",
            )
            .await;
        channel
            .on_reaction(&dm(), user_id!("@bot:example.org"), &post.event, "✅")
            .await;
        channel
            .on_reply(
                &dm(),
                user_id!("@bot:example.org"),
                &owned_event_id!("$r"),
                &post.event,
                false,
                "approve",
            )
            .await;
        assert!(decisions(&channel).is_empty());
        assert!(matrix.calls().is_empty());
    }

    #[tokio::test]
    async fn a_refused_reaction_is_answered_mentioning_the_one_who_reacted() {
        let (channel, matrix) = channel(vec![Err(refused(
            ErrorCode::NotAnApprover,
            "request r1: carol is not one of its approvers",
        ))]);
        let post = posted(&channel, &matrix).await;
        let carol = owned_user_id!("@carol:example.org");
        channel.on_reaction(&dm(), &carol, &post.event, "✅").await;
        let calls = matrix.calls();
        assert_eq!(
            notices(&calls),
            [(
                serde_json::json!({"user_ids": ["@carol:example.org"]}),
                "@carol:example.org: request r1: carol is not one of its approvers".to_owned(),
                serde_json::json!({"m.in_reply_to": {"event_id": "$e1"}}),
            )]
        );
        let Call::Send { content, .. } = &calls[0] else {
            panic!()
        };
        assert_eq!(
            content["formatted_body"],
            "<a href=\"https://matrix.to/#/@carol:example.org\">@carol:example.org</a>: request r1: carol is not one of its approvers"
        );
        // Nothing was decided, and the post still offers its reactions.
        channel.on_reaction(&dm(), &carol, &post.event, "✅").await;
        assert_eq!(decisions(&channel).len(), 2);

        // A stranger hears that they are none of the users.
        let (stranger, matrix) = self::channel(vec![Err(DecisionError::UnknownActor(Actor::new(
            "@mallory:example.org",
        )))]);
        let channel = stranger;
        let post = posted(&channel, &matrix).await;
        channel
            .on_reaction(
                &dm(),
                &owned_user_id!("@mallory:example.org"),
                &post.event,
                "❌",
            )
            .await;
        assert_eq!(
            notices(&matrix.calls())[0].1,
            "@mallory:example.org: @mallory:example.org is not a known user"
        );
    }

    #[tokio::test]
    async fn a_reaction_to_a_request_decided_elsewhere_is_ignored_quietly() {
        let (channel, matrix) = channel(vec![Err(refused(
            ErrorCode::NotPending,
            "request r1 is not pending",
        ))]);
        let post = posted(&channel, &matrix).await;
        channel
            .on_reaction(&dm(), &alice(), &post.event, "✅")
            .await;
        assert!(matrix.calls().is_empty());
    }

    #[tokio::test]
    async fn replies_approve_for_the_time_asked_another_time_or_none() {
        let (channel, matrix) = channel(vec![Ok(RequestState::Pending)]);
        let post = posted(&channel, &matrix).await;
        let reply = owned_event_id!("$reply");
        for body in [
            "approve",
            "Approve 30m",
            "approve forever",
            "deny not today",
        ] {
            channel
                .on_reply(&dm(), &alice(), &reply, &post.event, false, body)
                .await;
        }
        let actions: Vec<String> = decisions(&channel)
            .into_iter()
            .map(|decision| match decision.action {
                Action::Approve { expires_in } => format!("approve {expires_in:?}"),
                Action::Deny { reason } => format!("deny {reason:?}"),
            })
            .collect();
        assert_eq!(
            actions,
            [
                "approve Some(1h)",
                "approve Some(30m)",
                "approve None",
                "deny Some(\"not today\")"
            ]
        );
    }

    #[tokio::test]
    async fn conversation_is_left_alone_and_mistakes_are_answered() {
        let (channel, matrix) = channel(vec![Ok(approved())]);
        let post = posted(&channel, &matrix).await;
        let reply = owned_event_id!("$reply");
        channel
            .on_reply(&dm(), &alice(), &reply, &post.event, false, "why this?")
            .await;
        assert!(matrix.calls().is_empty());
        channel
            .on_reply(&dm(), &alice(), &reply, &post.event, false, "approve soon")
            .await;
        channel
            .on_reply(
                &dm(),
                &alice(),
                &reply,
                &post.event,
                true,
                &format!("deny {}", "x".repeat(301)),
            )
            .await;
        assert!(decisions(&channel).is_empty());
        let notices = notices(&matrix.calls());
        assert!(
            notices[0]
                .1
                .starts_with("@alice:example.org: Not a duration.")
        );
        assert_eq!(
            notices[0].2,
            serde_json::json!({"m.in_reply_to": {"event_id": "$e1"}})
        );
        // Written in the post's thread, it is answered there.
        assert_eq!(
            notices[1].1,
            "@alice:example.org: The reason is 301 characters long, and at most 300 are taken."
        );
        assert_eq!(
            notices[1].2,
            serde_json::json!({
                "rel_type": "m.thread",
                "event_id": "$e1",
                "m.in_reply_to": {"event_id": "$reply"},
            })
        );
    }

    #[tokio::test]
    async fn a_command_to_a_decided_request_is_answered_that_it_was_decided() {
        let (channel, matrix) = channel(vec![
            Ok(approved()),
            Err(refused(ErrorCode::NotPending, "request r1 is not pending")),
        ]);
        let post = posted(&channel, &matrix).await;
        let reply = owned_event_id!("$reply");
        channel
            .on_reply(&dm(), &alice(), &reply, &post.event, false, "approve")
            .await;
        matrix.calls();
        channel
            .on_reply(&dm(), &alice(), &reply, &post.event, false, "deny")
            .await;
        // Known to be decided: the policy is not asked again.
        assert_eq!(decisions(&channel).len(), 1);
        assert_eq!(
            notices(&matrix.calls())[0].1,
            "@alice:example.org: Request r1 is no longer pending: it was decided already, or it ended."
        );

        // Decided where the channel did not see it: the policy says so.
        let (elsewhere, matrix) = self::channel(vec![Err(refused(
            ErrorCode::NotPending,
            "request r1 is not pending",
        ))]);
        let post = posted(&elsewhere, &matrix).await;
        elsewhere
            .on_reply(&dm(), &alice(), &reply, &post.event, false, "approve")
            .await;
        assert!(notices(&matrix.calls())[0].1.contains("no longer pending"));
    }

    #[tokio::test]
    async fn an_undecryptable_reply_is_answered_with_what_to_do_instead() {
        let (channel, matrix) = channel(vec![Ok(approved())]);
        let post = posted(&channel, &matrix).await;
        channel
            .on_undecryptable_reply(
                &dm(),
                &alice(),
                &owned_event_id!("$utd"),
                &post.event,
                false,
            )
            .await;
        assert!(decisions(&channel).is_empty());
        let notices = notices(&matrix.calls());
        assert_eq!(notices[0].1, format!("@alice:example.org: {UNDECRYPTABLE}"));
        // Not to a post: nothing.
        channel
            .on_undecryptable_reply(
                &dm(),
                &alice(),
                &owned_event_id!("$utd"),
                &owned_event_id!("$other"),
                false,
            )
            .await;
        assert!(matrix.calls().is_empty());
    }

    #[tokio::test]
    async fn posts_from_before_a_restart_are_known_and_updated() {
        let post = Post {
            room: dm(),
            event: owned_event_id!("$old"),
            approve: Some(owned_event_id!("$yes")),
            deny: Some(owned_event_id!("$no")),
            requested_for: Some("1h".parse().unwrap()),
            partial: false,
        };
        let matrix = FakeMatrix::default();
        let channel = channel_with(matrix.clone(), vec![Ok(approved())]).with_posted([
            ("r1".to_owned(), post.to_ref()),
            ("r2".to_owned(), MessageRef::new("C0123:1.100")),
        ]);
        channel
            .on_reaction(&dm(), &alice(), &post.event, "✅")
            .await;
        assert_eq!(decisions(&channel)[0].request, "r1");
        let calls = matrix.calls();
        assert_eq!(calls.len(), 3, "{calls:?}");
        assert!(matches!(&calls[0], Call::Edit { event, .. } if event == "$old"));
    }

    #[tokio::test]
    async fn updates_edit_the_post_and_take_the_reactions_back_once_decided() {
        let (channel, matrix) = channel(vec![Ok(approved())]);
        let post = posted(&channel, &matrix).await;
        // Still pending and unchanged: nothing to send.
        channel.update(&post.to_ref(), &request()).await.unwrap();
        assert!(matrix.calls().is_empty());
        let mut expired = request();
        expired.state = RequestState::Expired;
        channel.update(&post.to_ref(), &expired).await.unwrap();
        let calls = matrix.calls();
        assert!(
            matches!(&calls[0], Call::Edit { body, .. } if body.ends_with("⌛ Expired without a decision"))
        );
        assert_eq!(calls.len(), 3);

        assert!(
            channel
                .update(&MessageRef::new("nonsense"), &expired)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn an_edit_that_failed_is_tried_again() {
        let matrix = FakeMatrix(Arc::new(Fake {
            broken_edits: true,
            ..Fake::default()
        }));
        let channel = channel_with(matrix.clone(), vec![Ok(approved())]);
        let post = posted(&channel, &matrix).await;
        let mut expired = request();
        expired.state = RequestState::Expired;
        assert!(channel.update(&post.to_ref(), &expired).await.is_err());
        // The reactions were taken back all the same.
        assert_eq!(matrix.calls().len(), 2);
        assert!(channel.update(&post.to_ref(), &expired).await.is_err());
        assert!(
            channel.posts()[&post.event].shown.is_none(),
            "the edit is still to be made"
        );
    }

    #[test]
    fn an_edit_replaces_the_post_and_mentions_nobody() {
        let message = render(&request());
        let content =
            serde_json::to_value(edit_content(&owned_event_id!("$post"), &message)).unwrap();
        assert_eq!(content["m.relates_to"]["rel_type"], "m.replace");
        assert_eq!(content["m.relates_to"]["event_id"], "$post");
        assert_eq!(content["m.new_content"]["body"], message.body);
        assert_eq!(content["m.new_content"]["formatted_body"], message.html);
        assert_eq!(
            content["m.new_content"]["m.mentions"],
            serde_json::json!({})
        );
        assert_eq!(content["m.mentions"], serde_json::json!({}));
        assert_eq!(content["body"], format!("* {}", message.body));
    }

    #[test]
    fn a_request_too_long_is_refused_saying_why() {
        let (channel, _) = channel(vec![Ok(approved())]);
        let mut long = request();
        long.reason = "x".repeat(crate::render::ROOM);
        let why = channel.fits(&long).unwrap_err();
        assert!(why.ends_with("shorten it"), "{why}");
        assert!(channel.fits(&request()).is_ok());
    }

    fn denied() -> RequestState {
        RequestState::Denied {
            by: "alice".into(),
            at: Timestamp::UNIX_EPOCH,
            denial_reason: None,
        }
    }

    fn reaction(n: u32, target: &EventId, key: &str) -> Inbound {
        Inbound::Reaction {
            sender: alice(),
            event: format!("$r{n}").try_into().unwrap(),
            target: target.to_owned(),
            key: key.into(),
        }
    }

    /// Prepares `update` and handles it, as the bot does with what a sync brought.
    async fn take(channel: &Channel, update: RoomUpdate) {
        for prepared in channel.prepare(vec![update]).await.unwrap() {
            channel.receive(prepared).await;
        }
    }

    fn update(gap: Option<&str>, events: Vec<Inbound>) -> RoomUpdate {
        RoomUpdate {
            room: dm(),
            gap: gap.map(|from| Gap {
                from: from.into(),
                to: "since".into(),
            }),
            events,
        }
    }

    #[tokio::test]
    async fn a_decision_a_sync_left_out_is_taken_once_and_before_what_came_after() {
        // While ProxyBox was down alice denied, and then the room went on: more than a sync
        // brings. What it brought is conversation, then her ✅ by mistake, after the ❌.
        let (channel, matrix) = channel(vec![Ok(denied()), Ok(approved())]);
        let post = posted(&channel, &matrix).await;
        {
            // Newest first, as the homeserver pages back: conversation (none of it kept),
            // the ❌, then more conversation, page after page.
            let mut pages = matrix.0.pages.lock().unwrap();
            pages.insert("prev".into(), (vec![], Some("p1".into())));
            pages.insert(
                "p1".into(),
                (vec![reaction(1, &post.event, "❌")], Some("p2".into())),
            );
            pages.insert("p2".into(), (vec![], Some("p2".into())));
        }
        take(
            &channel,
            update(Some("prev"), vec![reaction(2, &post.event, "✅")]),
        )
        .await;
        let made = decisions(&channel);
        assert_eq!(made.len(), 1, "{made:?}");
        assert!(matches!(made[0].action, Action::Deny { reason: None }));

        // The same events again, as a fetch that overlaps another: nothing more.
        take(
            &channel,
            update(Some("prev"), vec![reaction(1, &post.event, "❌")]),
        )
        .await;
        assert!(decisions(&channel).is_empty());
    }

    #[tokio::test]
    async fn the_operations_on_a_request_are_taken_in_the_timeline_s_order() {
        let (channel, matrix) = channel(vec![Ok(denied()), Ok(approved())]);
        let post = posted(&channel, &matrix).await;
        take(
            &channel,
            update(
                None,
                vec![
                    reaction(1, &post.event, "❌"),
                    Inbound::Reply {
                        sender: alice(),
                        event: owned_event_id!("$reply"),
                        target: post.event.clone(),
                        in_thread: false,
                        body: "approve".into(),
                    },
                ],
            ),
        )
        .await;
        let made = decisions(&channel);
        assert_eq!(made.len(), 1, "{made:?}");
        assert!(matches!(made[0].action, Action::Deny { .. }));
        // The approval after it is answered that the request was decided.
        assert!(
            notices(&matrix.calls())
                .iter()
                .any(|(_, body, _)| body.contains("no longer pending"))
        );
    }

    #[tokio::test]
    async fn a_request_not_shown_whole_is_not_approved_here_but_may_be_denied() {
        let (channel, matrix) = channel(vec![Ok(denied())]);
        let mut long = request();
        long.reason = "x".repeat(crate::render::ROOM);
        let message = channel
            .post(&Recipient::new("@alice:example.org"), &long)
            .await
            .unwrap();
        let post = Post::from_ref(&message).unwrap();
        assert!(post.partial);
        assert_eq!(post.approve, None);
        matrix.calls();

        let reply = owned_event_id!("$reply");
        channel
            .on_reaction(&dm(), &alice(), &post.event, "✅")
            .await;
        for body in ["approve", "approve 30m", "approve forever"] {
            channel
                .on_reply(&dm(), &alice(), &reply, &post.event, false, body)
                .await;
        }
        assert!(decisions(&channel).is_empty());
        let notices = notices(&matrix.calls());
        assert_eq!(notices.len(), 4);
        assert!(
            notices[0].1.contains("cannot be approved in Matrix"),
            "{}",
            notices[0].1
        );

        // So it is after a restart, from what ProxyBox kept.
        let matrix = FakeMatrix::default();
        let restarted = channel_with(matrix.clone(), vec![Ok(denied())])
            .with_posted([("r1".to_owned(), message.clone())]);
        restarted
            .on_reaction(&dm(), &alice(), &post.event, "✅")
            .await;
        assert!(decisions(&restarted).is_empty());
        assert!(notices_of(&matrix)[0].contains("cannot be approved in Matrix"));

        // Denying is offered, and works.
        restarted
            .on_reply(&dm(), &alice(), &reply, &post.event, false, "deny too long")
            .await;
        assert!(matches!(
            &decisions(&restarted)[0].action,
            Action::Deny { reason: Some(reason) } if reason == "too long"
        ));
    }

    fn notices_of(matrix: &FakeMatrix) -> Vec<String> {
        notices(&matrix.calls())
            .into_iter()
            .map(|(_, body, _)| body)
            .collect()
    }

    #[tokio::test]
    async fn a_request_decided_while_the_bot_reacts_loses_the_reactions_once_they_are_known() {
        let matrix = FakeMatrix(Arc::new(Fake {
            held_reactions: Some(tokio::sync::Semaphore::new(0)),
            ..Fake::default()
        }));
        let channel = channel_with(matrix.clone(), vec![Ok(approved())]);
        let posting = {
            let channel = channel.clone();
            tokio::spawn(async move {
                channel
                    .post(&Recipient::new("@alice:example.org"), &request())
                    .await
                    .unwrap()
            })
        };
        // The post is sent; the bot's reactions are not yet.
        let post = loop {
            if let Some(Call::Send { .. }) = matrix.0.calls.lock().unwrap().first() {
                break owned_event_id!("$e1");
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        };
        channel.on_reaction(&dm(), &alice(), &post, "✅").await;
        assert_eq!(decisions(&channel).len(), 1);
        matrix.0.held_reactions.as_ref().unwrap().add_permits(2);
        let message = posting.await.unwrap();
        let reactions: Vec<String> = Post::from_ref(&message)
            .unwrap()
            .reactions()
            .map(ToString::to_string)
            .collect();
        assert_eq!(reactions.len(), 2);
        let redacted: Vec<String> = matrix
            .calls()
            .into_iter()
            .filter_map(|call| match call {
                Call::Redact { event } => Some(event),
                _ => None,
            })
            .collect();
        assert_eq!(redacted, reactions);
    }

    #[tokio::test]
    async fn a_reaction_that_could_not_be_taken_back_is_tried_again() {
        let (channel, matrix) = channel(vec![Ok(approved())]);
        let post = posted(&channel, &matrix).await;
        matrix.0.broken_redactions.store(true, Ordering::SeqCst);
        let mut expired = request();
        expired.state = RequestState::Expired;
        channel.update(&post.to_ref(), &expired).await.unwrap();
        assert!(
            !matrix
                .calls()
                .iter()
                .any(|call| matches!(call, Call::Redact { .. }))
        );
        matrix.0.broken_redactions.store(false, Ordering::SeqCst);
        channel.update(&post.to_ref(), &expired).await.unwrap();
        assert_eq!(
            matrix.calls(),
            [
                Call::Redact {
                    event: "$e2".into()
                },
                Call::Redact {
                    event: "$e3".into()
                }
            ]
        );
        // Taken back once.
        channel.update(&post.to_ref(), &expired).await.unwrap();
        assert!(matrix.calls().is_empty());
    }

    #[tokio::test]
    async fn what_a_sync_left_out_of_a_room_without_posts_is_not_fetched() {
        let (channel, matrix) = channel(vec![Ok(denied())]);
        posted(&channel, &matrix).await;
        take(
            &channel,
            RoomUpdate {
                room: owned_room_id!("!joined-just-now:example.org"),
                gap: Some(Gap {
                    from: "prev".into(),
                    to: "since".into(),
                }),
                events: Vec::new(),
            },
        )
        .await;
        assert_eq!(matrix.0.history_calls.load(Ordering::SeqCst), 0);
        // Where a request was posted, it is.
        take(&channel, update(Some("prev"), Vec::new())).await;
        assert_eq!(matrix.0.history_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn nothing_of_a_sync_is_handled_until_what_it_left_out_is_fetched() {
        // An old ❌ in what the sync left out, a new ✅ in what it brought; and another room's
        // update in the same sync.
        let (channel, matrix) = channel(vec![Ok(denied()), Ok(approved())]);
        let post = posted(&channel, &matrix).await;
        matrix
            .0
            .pages
            .lock()
            .unwrap()
            .insert("prev".into(), (vec![reaction(1, &post.event, "❌")], None));
        let sync = vec![
            update(Some("prev"), vec![reaction(2, &post.event, "✅")]),
            RoomUpdate {
                room: owned_room_id!("!other:example.org"),
                gap: None,
                events: vec![reaction(3, &post.event, "✅")],
            },
        ];
        // One failure: none of the sync is prepared.
        matrix.0.history_failures.store(1, Ordering::SeqCst);
        assert!(channel.prepare(sync.clone()).await.is_err());

        // Two failures: fetched again, after a pause each, until it is fetched.
        matrix.0.history_failures.store(2, Ordering::SeqCst);
        matrix.0.history_calls.store(0, Ordering::SeqCst);
        let pauses = StdMutex::new(Vec::new());
        let prepared = channel
            .prepare_all(sync, |failures| {
                pauses.lock().unwrap().push(failures);
                std::time::Duration::ZERO
            })
            .await;
        assert_eq!(*pauses.lock().unwrap(), [1, 2]);
        assert_eq!(matrix.0.history_calls.load(Ordering::SeqCst), 3);
        assert!(decisions(&channel).is_empty());
        // The ❌ first, and the ✅ after it changes nothing.
        for prepared in prepared {
            channel.receive(prepared).await;
        }
        let made = decisions(&channel);
        assert_eq!(made.len(), 1, "{made:?}");
        assert!(matches!(made[0].action, Action::Deny { .. }));
    }
}
