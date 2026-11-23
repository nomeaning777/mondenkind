//! The approval channel: posts requests to approvers and turns their clicks into decisions.
//!
//! One [`SlackChannel`] serves both directions. As an [`ApprovalChannel`] it posts and updates
//! messages with the bot token; as an [`EnvelopeHandler`] it receives button clicks and modal
//! submissions over Socket Mode, asks the [`DecisionHandler`] to decide, and reflects the
//! result: the message is updated on success, and the approver alone sees the reason on
//! failure.

use std::sync::Arc;

use async_trait::async_trait;
use jiff::Span;
use mondenkind_api::PermissionRequest;
use mondenkind_approval::{
    Action, ApprovalChannel, ChannelError, Decision, DecisionHandler, MessageRef, Recipient,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tracing::{info, warn};

use crate::interaction::{
    ButtonValue, INPUT_EXPIRY, INPUT_REASON, Interaction, MODAL_APPROVE, MODAL_DENY, ModalContext,
    approve_modal, deny_modal, modal_error,
};
use crate::render::{
    ACTION_APPROVE, ACTION_APPROVE_WITH, ACTION_DENY, DENIAL_REASON, Message,
    denial_reason_too_long, escape, fits, render,
};
use crate::socket::{Envelope, EnvelopeHandler};
use crate::web::{WebApi, WebApiError};

/// Posts to approvers and handles what they click.
pub struct SlackChannel<H> {
    /// Bound to the bot token.
    bot: WebApi,
    handler: Arc<H>,
}

impl<H> Clone for SlackChannel<H> {
    fn clone(&self) -> Self {
        Self {
            bot: self.bot.clone(),
            handler: self.handler.clone(),
        }
    }
}

#[derive(Deserialize)]
struct Posted {
    ts: String,
}

#[derive(Deserialize)]
struct Opened {
    channel: Channel,
}

#[derive(Deserialize)]
struct Channel {
    id: String,
}

impl<H: DecisionHandler> SlackChannel<H> {
    pub fn new(bot: WebApi, handler: H) -> Self {
        Self {
            bot,
            handler: Arc::new(handler),
        }
    }

    // ---- outbound ----

    /// The conversation to post in: a DM is opened for a user id, other ids are used as given.
    async fn conversation(&self, to: &Recipient) -> Result<String, WebApiError> {
        if !to.as_str().starts_with('U') {
            return Ok(to.as_str().to_owned());
        }
        let opened: Opened = self
            .bot
            .call("conversations.open", &json!({ "users": to.as_str() }))
            .await?;
        Ok(opened.channel.id)
    }

    async fn post_message(&self, channel: &str, message: &Message) -> Result<String, WebApiError> {
        let posted: Posted = self
            .bot
            .call(
                "chat.postMessage",
                &json!({ "channel": channel, "text": message.text, "blocks": message.blocks }),
            )
            .await?;
        Ok(posted.ts)
    }

    async fn update_message(
        &self,
        channel: &str,
        ts: &str,
        message: &Message,
    ) -> Result<(), WebApiError> {
        self.bot
            .call::<Value>(
                "chat.update",
                &json!({ "channel": channel, "ts": ts, "text": message.text, "blocks": message.blocks }),
            )
            .await?;
        Ok(())
    }

    async fn open_view(&self, trigger_id: &str, view: Value) -> Result<(), WebApiError> {
        self.bot
            .call::<Value>(
                "views.open",
                &json!({ "trigger_id": trigger_id, "view": view }),
            )
            .await?;
        Ok(())
    }

    /// A message only `user` sees, in `channel`: `text` as it is, none of it Slack's syntax.
    async fn whisper(&self, channel: &str, user: &str, text: &str) -> Result<(), WebApiError> {
        self.bot
            .call::<Value>(
                "chat.postEphemeral",
                &json!({ "channel": channel, "user": user, "text": escape(text) }),
            )
            .await?;
        Ok(())
    }

    // ---- inbound ----

    /// Applies a decision and, if it took, updates the message in the background.
    async fn decide(
        &self,
        decision: Decision,
        channel: &str,
        ts: &str,
    ) -> Result<(), mondenkind_approval::DecisionError> {
        let request = decision.request.clone();
        let actor = decision.actor.clone();
        match self.handler.decide(decision).await {
            Ok(view) => {
                info!(%request, %actor, "decided from Slack");
                let this = self.clone();
                let (channel, ts) = (channel.to_owned(), ts.to_owned());
                tokio::spawn(async move {
                    if let Err(error) = this.update_message(&channel, &ts, &render(&view)).await {
                        warn!(%request, %error, "could not update the request message");
                    }
                });
                Ok(())
            }
            Err(error) => {
                info!(%request, %actor, %error, "decision from Slack refused");
                Err(error)
            }
        }
    }

    async fn on_block_actions(
        &self,
        user: String,
        trigger_id: String,
        channel: Option<String>,
        ts: Option<String>,
        actions: Vec<crate::interaction::ActionRef>,
    ) {
        let (Some(channel), Some(ts)) = (channel, ts) else {
            warn!(%user, "block action outside a message; ignoring");
            return;
        };
        for action in actions {
            let Some(value) = action.value.as_deref().and_then(ButtonValue::decode) else {
                warn!(%user, action = action.action_id, "button without a request; ignoring");
                continue;
            };
            let context = ModalContext {
                request: value.request.clone(),
                channel: channel.clone(),
                ts: ts.clone(),
            };
            let result = match action.action_id.as_str() {
                ACTION_APPROVE => {
                    let decision = Decision {
                        request: value.request,
                        actor: mondenkind_approval::Actor::new(&user),
                        action: Action::Approve {
                            expires_in: value.expires_in,
                        },
                    };
                    match self.decide(decision, &channel, &ts).await {
                        Ok(()) => Ok(()),
                        Err(error) => self.whisper(&channel, &user, &error.to_string()).await,
                    }
                }
                ACTION_APPROVE_WITH => {
                    self.open_view(&trigger_id, approve_modal(&context, value.max_duration))
                        .await
                }
                ACTION_DENY => self.open_view(&trigger_id, deny_modal(&context)).await,
                other => {
                    warn!(%user, action = other, "unknown button; ignoring");
                    Ok(())
                }
            };
            if let Err(error) = result {
                warn!(%user, action = action.action_id, %error, "could not answer the button");
            }
        }
    }

    async fn on_view_submission(
        &self,
        user: String,
        view: crate::interaction::View,
    ) -> Option<Value> {
        let Some(context) = ModalContext::decode(&view.private_metadata) else {
            warn!(%user, callback = view.callback_id, "modal without context; ignoring");
            return None;
        };
        let (input, action) = match view.callback_id.as_str() {
            MODAL_APPROVE => {
                let expires_in = match view.text(INPUT_EXPIRY).map(str::parse::<Span>) {
                    None => None,
                    Some(Ok(span)) => Some(span),
                    Some(Err(error)) => {
                        info!(%user, %error, "expiry not understood");
                        return Some(modal_error(
                            INPUT_EXPIRY,
                            "Not a duration. Try 1h 30m or 2d, or leave it empty.",
                        ));
                    }
                };
                (INPUT_EXPIRY, Action::Approve { expires_in })
            }
            MODAL_DENY => {
                let reason = view.text(INPUT_REASON).map(str::to_owned);
                // Slack holds the input to a number of characters that always has room. If
                // it counts them another way than that number reckons with, the reason is
                // not taken: none is recorded here that would be shown cut short.
                if let Some(len) = reason.as_deref().and_then(denial_reason_too_long) {
                    info!(%user, len, "reason for a denial too long to be shown");
                    return Some(modal_error(
                        INPUT_REASON,
                        format!(
                            "Too long: this takes {len} bytes where it is shown, and at most \
                             {DENIAL_REASON} fit."
                        ),
                    ));
                }
                (INPUT_REASON, Action::Deny { reason })
            }
            other => {
                warn!(%user, callback = other, "unknown modal; ignoring");
                return None;
            }
        };
        let decision = Decision {
            request: context.request,
            actor: mondenkind_approval::Actor::new(&user),
            action,
        };
        match self.decide(decision, &context.channel, &context.ts).await {
            Ok(()) => None,
            Err(error) => Some(modal_error(input, error.to_string())),
        }
    }
}

/// The channel's name in records of where requests were posted.
pub const CHANNEL_NAME: &str = "slack";

/// Whether `id` is the id of a Slack channel, a place messages are posted in for whoever is
/// there: `C` or `G`, then capital letters and digits (`C0123ABCDE`). A channel's name
/// (`#infra`) is not one, nor is a person's id (`U…`) or that of a direct message (`D…`),
/// which lead to one person.
pub fn is_channel_id(id: &str) -> bool {
    let Some(rest) = id.strip_prefix(['C', 'G']) else {
        return false;
    };
    !rest.is_empty()
        && rest
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
}

#[async_trait]
impl<H: DecisionHandler> ApprovalChannel for SlackChannel<H> {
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
        let channel = self.conversation(to).await?;
        let ts = self.post_message(&channel, &render(request)).await?;
        Ok(MessageRef::new(format!("{channel}:{ts}")))
    }

    async fn update(
        &self,
        message: &MessageRef,
        request: &PermissionRequest,
    ) -> Result<(), ChannelError> {
        let Some((channel, ts)) = message.as_str().split_once(':') else {
            return Err(format!("malformed message reference {message}").into());
        };
        self.update_message(channel, ts, &render(request)).await?;
        Ok(())
    }
}

impl<H: DecisionHandler> EnvelopeHandler for SlackChannel<H> {
    /// Only a modal's submission is answered with something: what is wrong with its input.
    /// A button is acknowledged as it arrives, and the decision made after.
    fn answers(&self, envelope: &Envelope) -> bool {
        envelope.kind == "interactive" && envelope.payload["type"] == "view_submission"
    }

    async fn handle(&self, envelope: Envelope) -> Option<Value> {
        if envelope.kind != "interactive" {
            return None;
        }
        let interaction: Interaction = match serde_json::from_value(envelope.payload) {
            Ok(interaction) => interaction,
            Err(error) => {
                warn!(%error, "could not read an interaction; ignoring");
                return None;
            }
        };
        match interaction {
            Interaction::BlockActions {
                user,
                trigger_id,
                container,
                actions,
            } => {
                self.on_block_actions(
                    user.id,
                    trigger_id,
                    container.channel_id,
                    container.message_ts,
                    actions,
                )
                .await;
                None
            }
            Interaction::ViewSubmission { user, view } => {
                self.on_view_submission(user.id, view).await
            }
            Interaction::Other => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::time::Duration;

    use http::StatusCode;
    use jiff::Timestamp;
    use mondenkind_api::{self as api, RequestState, RequestedItem};
    use mondenkind_approval::{Actor, DecisionError};

    use super::*;
    use crate::web::Token;
    use crate::web::tests::{Seen, fake_slack_with};

    /// Records decisions; answers with a fixed outcome.
    struct FakeHandler {
        decisions: Mutex<Vec<Decision>>,
        outcome: Result<RequestState, DecisionError>,
    }

    impl DecisionHandler for FakeHandler {
        async fn decide(&self, decision: Decision) -> Result<PermissionRequest, DecisionError> {
            let id = decision.request.clone();
            self.decisions.lock().unwrap().push(decision);
            self.outcome.clone().map(|state| {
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

    fn too_long() -> DecisionError {
        DecisionError::Refused(api::Error {
            code: api::ErrorCode::ApprovalTooLong,
            message: "approval may last at most 2h".into(),
        })
    }

    /// A Slack that answers every method plausibly.
    fn respond(path: &str, _: &Value) -> (StatusCode, Vec<(&'static str, &'static str)>, Value) {
        let body = match path {
            "/api/conversations.open" => json!({"ok": true, "channel": {"id": "D0ALICE"}}),
            "/api/chat.postMessage" => json!({"ok": true, "channel": "D0ALICE", "ts": "1.100"}),
            _ => json!({"ok": true}),
        };
        (StatusCode::OK, vec![], body)
    }

    async fn channel(
        outcome: Result<RequestState, DecisionError>,
    ) -> (SlackChannel<FakeHandler>, Arc<Mutex<Vec<Seen>>>) {
        let (base, seen) = fake_slack_with(respond).await;
        let bot = WebApi::new(Token::new("xoxb-test"))
            .unwrap()
            .with_base_url(base);
        let handler = FakeHandler {
            decisions: Mutex::new(Vec::new()),
            outcome,
        };
        (SlackChannel::new(bot, handler), seen)
    }

    /// Waits until Slack has seen `count` calls, as updates happen in the background.
    async fn calls(seen: &Arc<Mutex<Vec<Seen>>>, count: usize) -> Vec<Seen> {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if seen.lock().unwrap().len() >= count {
                    return seen.lock().unwrap().clone();
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("expected {count} calls, saw {:?}", seen.lock().unwrap()))
    }

    fn envelope(payload: Value) -> Envelope {
        Envelope {
            envelope_id: "e1".into(),
            kind: "interactive".into(),
            payload,
            accepts_response_payload: true,
        }
    }

    fn click(action_id: &str, value: &ButtonValue) -> Value {
        json!({
            "type": "block_actions",
            "user": {"id": "U0ALICE"},
            "trigger_id": "123.456.abc",
            "container": {"channel_id": "D0ALICE", "message_ts": "1.100"},
            "actions": [{"action_id": action_id, "value": value.encode()}],
        })
    }

    fn submit(callback_id: &str, input: &str, text: Option<&str>) -> Value {
        json!({
            "type": "view_submission",
            "user": {"id": "U0ALICE"},
            "view": {
                "callback_id": callback_id,
                "private_metadata": ModalContext {
                    request: "r1".into(),
                    channel: "D0ALICE".into(),
                    ts: "1.100".into(),
                }.encode(),
                "state": {"values": {input: {input: {"type": "plain_text_input", "value": text}}}},
            },
        })
    }

    #[tokio::test]
    async fn posting_to_a_user_opens_a_dm_first() {
        let (channel, seen) = channel(Ok(approved())).await;

        let message = channel
            .post(&Recipient::new("U0ALICE"), &request())
            .await
            .unwrap();

        assert_eq!(message.as_str(), "D0ALICE:1.100");
        let seen = seen.lock().unwrap();
        assert_eq!(seen[0].path, "/api/conversations.open");
        assert_eq!(seen[0].body, json!({"users": "U0ALICE"}));
        assert_eq!(seen[1].path, "/api/chat.postMessage");
        assert_eq!(seen[1].body["channel"], "D0ALICE");
        assert_eq!(
            seen[1].body["text"],
            "Permission request r1 from dev: pending"
        );
        assert!(seen[1].body["blocks"].is_array());
    }

    #[tokio::test]
    async fn the_channel_says_what_it_does_not_show_whole() {
        let (channel, seen) = channel(Ok(approved())).await;
        let fitting = request();
        let mut long = request();
        long.reason = "a".repeat(2990);

        assert_eq!(channel.fits(&fitting), Ok(()));
        assert_eq!(
            channel.fits(&long),
            Err(
                "the reason takes 2992 bytes as an approver is shown it, and at most 2991 fit"
                    .to_owned()
            )
        );
        // Slack is not asked: the answer is there before a request is taken.
        assert!(seen.lock().unwrap().is_empty());

        // What the channel says of a request is how it posts it: the one that fits can be
        // approved where it is read, the other cannot.
        for request in [&fitting, &long] {
            channel
                .post(&Recipient::new("C0OPS"), request)
                .await
                .unwrap();
        }
        let seen = seen.lock().unwrap();
        let buttons = |posted: &Seen| -> Vec<String> {
            posted.body["blocks"]
                .as_array()
                .unwrap()
                .iter()
                .find(|block| block["type"] == "actions")
                .expect("an actions block")["elements"]
                .as_array()
                .unwrap()
                .iter()
                .map(|button| button["action_id"].as_str().unwrap().to_owned())
                .collect()
        };
        assert_eq!(buttons(&seen[0]), ["approve", "approve_with", "deny"]);
        assert_eq!(buttons(&seen[1]), ["deny"]);
    }

    #[tokio::test]
    async fn posting_to_a_channel_and_updating_use_the_ids_as_given() {
        let (channel, seen) = channel(Ok(approved())).await;

        channel
            .post(&Recipient::new("C0OPS"), &request())
            .await
            .unwrap();
        let mut decided = request();
        decided.state = approved();
        channel
            .update(&MessageRef::new("C0OPS:1.100"), &decided)
            .await
            .unwrap();
        let error = channel
            .update(&MessageRef::new("garbage"), &decided)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("malformed"), "{error}");

        let seen = seen.lock().unwrap();
        assert_eq!(seen[0].path, "/api/chat.postMessage");
        assert_eq!(seen[0].body["channel"], "C0OPS");
        assert_eq!(seen[1].path, "/api/chat.update");
        assert_eq!(seen[1].body["channel"], "C0OPS");
        assert_eq!(seen[1].body["ts"], "1.100");
        assert_eq!(
            seen[1].body["text"],
            "Permission request r1 from dev: approved"
        );
    }

    #[tokio::test]
    async fn the_approve_button_decides_and_updates_the_message() {
        let (channel, seen) = channel(Ok(approved())).await;
        let value = ButtonValue {
            request: "r1".into(),
            expires_in: Some("1h".parse().unwrap()),
            max_duration: None,
        };

        let ack = channel
            .handle(envelope(click(ACTION_APPROVE, &value)))
            .await;

        assert_eq!(ack, None);
        {
            let decisions = channel.handler.decisions.lock().unwrap();
            assert_eq!(decisions.len(), 1);
            assert_eq!(decisions[0].request, "r1");
            assert_eq!(decisions[0].actor, Actor::new("U0ALICE"));
            assert!(
                matches!(&decisions[0].action, Action::Approve { expires_in: Some(span) } if span.get_hours() == 1)
            );
        }
        let seen = calls(&seen, 1).await;
        assert_eq!(seen[0].path, "/api/chat.update");
        assert_eq!(seen[0].body["channel"], "D0ALICE");
        assert_eq!(seen[0].body["ts"], "1.100");
        assert_eq!(
            seen[0].body["text"],
            "Permission request r1 from dev: approved"
        );
    }

    #[tokio::test]
    async fn a_refused_button_decision_is_whispered_to_the_approver() {
        let (channel, seen) = channel(Err(too_long())).await;
        let value = ButtonValue {
            request: "r1".into(),
            expires_in: None,
            max_duration: None,
        };

        channel
            .handle(envelope(click(ACTION_APPROVE, &value)))
            .await;

        let seen = calls(&seen, 1).await;
        assert_eq!(seen[0].path, "/api/chat.postEphemeral");
        assert_eq!(
            seen[0].body,
            json!({"channel": "D0ALICE", "user": "U0ALICE", "text": "approval may last at most 2h"})
        );
    }

    #[test]
    fn a_channel_id_is_told_from_a_name_and_from_a_person() {
        for id in ["C0123ABCDE", "C024BE91L", "G0123ABCDE", "C1"] {
            assert!(is_channel_id(id), "{id}");
        }
        for id in [
            "",
            "C",
            "#infra",
            "infra",
            "general",
            "c0123abcde",
            "C0123abcde",
            "U0ALICE",
            "W0ALICE",
            "D0123ABCDE",
            "C0123-ABCDE",
            " C0123ABCDE",
            "C0123ABCDE ",
            "C0123ABCDE\n",
            "<#C0123ABCDE>",
            "https://example.slack.com/archives/C0123ABCDE",
            "C０１２３",
        ] {
            assert!(!is_channel_id(id), "{id:?}");
        }
    }

    #[tokio::test]
    async fn what_is_whispered_is_text_and_not_slack_syntax() {
        let refused = DecisionError::Refused(api::Error {
            code: api::ErrorCode::InvalidRequest,
            message: "expiry <!channel> is no duration & <1h is".into(),
        });
        let (channel, seen) = channel(Err(refused)).await;
        let value = ButtonValue {
            request: "r1".into(),
            expires_in: None,
            max_duration: None,
        };

        channel
            .handle(envelope(click(ACTION_APPROVE, &value)))
            .await;

        let seen = calls(&seen, 1).await;
        assert_eq!(seen[0].path, "/api/chat.postEphemeral");
        assert_eq!(
            seen[0].body["text"],
            "expiry &lt;!channel&gt; is no duration &amp; &lt;1h is"
        );
    }

    #[tokio::test]
    async fn the_other_buttons_open_modals_with_the_trigger() {
        let (channel, seen) = channel(Ok(approved())).await;
        let value = ButtonValue {
            request: "r1".into(),
            expires_in: None,
            max_duration: Some("2h".parse().unwrap()),
        };

        channel
            .handle(envelope(click(ACTION_APPROVE_WITH, &value)))
            .await;
        channel.handle(envelope(click(ACTION_DENY, &value))).await;

        assert!(channel.handler.decisions.lock().unwrap().is_empty());
        let seen = calls(&seen, 2).await;
        for call in &seen {
            assert_eq!(call.path, "/api/views.open");
            assert_eq!(call.body["trigger_id"], "123.456.abc");
            assert_eq!(
                ModalContext::decode(call.body["view"]["private_metadata"].as_str().unwrap())
                    .unwrap()
                    .ts,
                "1.100"
            );
        }
        assert_eq!(seen[0].body["view"]["callback_id"], MODAL_APPROVE);
        assert!(
            seen[0].body["view"]["blocks"][0]["hint"]["text"]
                .as_str()
                .unwrap()
                .contains("at most 2h")
        );
        assert_eq!(seen[1].body["view"]["callback_id"], MODAL_DENY);
    }

    #[tokio::test]
    async fn modal_submissions_decide_with_their_inputs() {
        let (channel, seen) = channel(Ok(approved())).await;

        let ack = channel
            .handle(envelope(submit(MODAL_APPROVE, INPUT_EXPIRY, Some(" 2h "))))
            .await;
        assert_eq!(ack, None);
        let ack = channel
            .handle(envelope(submit(MODAL_APPROVE, INPUT_EXPIRY, None)))
            .await;
        assert_eq!(ack, None);
        let ack = channel
            .handle(envelope(submit(MODAL_DENY, INPUT_REASON, Some("not now"))))
            .await;
        assert_eq!(ack, None);

        {
            let decisions = channel.handler.decisions.lock().unwrap();
            assert!(
                matches!(&decisions[0].action, Action::Approve { expires_in: Some(span) } if span.get_hours() == 2)
            );
            assert!(matches!(
                &decisions[1].action,
                Action::Approve { expires_in: None }
            ));
            assert!(
                matches!(&decisions[2].action, Action::Deny { reason: Some(reason) } if reason == "not now")
            );
        }
        let seen = calls(&seen, 3).await;
        assert!(seen.iter().all(|call| call.path == "/api/chat.update"));
    }

    #[tokio::test]
    async fn bad_or_refused_modal_inputs_keep_the_modal_open_with_an_error() {
        let (channel, seen) = channel(Err(too_long())).await;

        let ack = channel
            .handle(envelope(submit(
                MODAL_APPROVE,
                INPUT_EXPIRY,
                Some("yesterday"),
            )))
            .await
            .unwrap();
        assert_eq!(ack["response_action"], "errors");
        assert_eq!(
            ack["errors"][INPUT_EXPIRY],
            "Not a duration. Try 1h 30m or 2d, or leave it empty."
        );
        assert!(channel.handler.decisions.lock().unwrap().is_empty());

        let ack = channel
            .handle(envelope(submit(MODAL_APPROVE, INPUT_EXPIRY, Some("3h"))))
            .await
            .unwrap();
        assert_eq!(
            ack,
            json!({"response_action": "errors", "errors": {"expiry": "approval may last at most 2h"}})
        );
        let ack = channel
            .handle(envelope(submit(MODAL_DENY, INPUT_REASON, None)))
            .await
            .unwrap();
        assert_eq!(ack["errors"][INPUT_REASON], "approval may last at most 2h");

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(seen.lock().unwrap().is_empty(), "nothing is posted");
    }

    #[tokio::test]
    async fn a_reason_for_a_denial_with_no_room_is_not_taken() {
        let (channel, seen) = channel(Ok(approved())).await;

        // As many characters as the modal takes are taken, whatever they are: the longest
        // as they are shown is the `&`, at five bytes.
        let most = "&".repeat(crate::interaction::REASON_MAX_CHARS);
        let ack = channel
            .handle(envelope(submit(MODAL_DENY, INPUT_REASON, Some(&most))))
            .await;
        assert_eq!(ack, None);
        {
            let decisions = channel.handler.decisions.lock().unwrap();
            assert_eq!(decisions.len(), 1);
            assert!(
                matches!(&decisions[0].action, Action::Deny { reason: Some(reason) } if *reason == most)
            );
        }

        // Slack holds the input to that many. If more arrive all the same, the modal stays
        // open with what is wrong under the input, and nothing is decided.
        let ack = channel
            .handle(envelope(submit(
                MODAL_DENY,
                INPUT_REASON,
                Some(&format!("{most}&")),
            )))
            .await
            .unwrap();
        assert_eq!(
            ack,
            json!({"response_action": "errors", "errors": {"reason":
                "Too long: this takes 1505 bytes where it is shown, and at most 1500 fit."}})
        );
        assert_eq!(channel.handler.decisions.lock().unwrap().len(), 1);
        // Only the denial that was taken updates the post.
        calls(&seen, 1).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1, "{seen:?}");
        assert_eq!(seen[0].path, "/api/chat.update");
    }

    #[tokio::test]
    async fn noise_is_ignored() {
        let (channel, seen) = channel(Ok(approved())).await;

        assert_eq!(
            channel
                .handle(Envelope {
                    kind: "events_api".into(),
                    ..envelope(json!({"type": "event_callback"}))
                })
                .await,
            None
        );
        assert_eq!(
            channel.handle(envelope(json!({"type": "shortcut"}))).await,
            None
        );
        assert_eq!(channel.handle(envelope(json!({}))).await, None);
        assert_eq!(
            channel
                .handle(envelope(json!({
                    "type": "block_actions",
                    "user": {"id": "U0ALICE"},
                    "trigger_id": "t",
                    "actions": [{"action_id": "approve", "value": "r1"}],
                })))
                .await,
            None
        );

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(seen.lock().unwrap().is_empty());
        assert!(channel.handler.decisions.lock().unwrap().is_empty());
    }
}
