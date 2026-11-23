//! What crosses the wire when an approver interacts: the payloads Slack sends for button clicks
//! and modal submissions, the values the buttons carry, and the modals the app opens.
//!
//! Only the fields the channel uses are modelled; everything else in Slack's payloads is
//! skipped, and unknown interaction types are kept as [`Interaction::Other`].

use std::collections::BTreeMap;

use jiff::Span;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// `callback_id` of the modal that asks for an expiry before approving.
pub const MODAL_APPROVE: &str = "approve";
/// `callback_id` of the modal that asks for a reason before denying.
pub const MODAL_DENY: &str = "deny";
/// `block_id` and `action_id` of the expiry input in the approval modal.
pub const INPUT_EXPIRY: &str = "expiry";
/// `block_id` and `action_id` of the reason input in the denial modal.
pub const INPUT_REASON: &str = "reason";
/// The most characters the denial modal takes as a reason. Slack holds the input to it, and
/// so many always have room where the reason is shown afterwards.
pub const REASON_MAX_CHARS: usize = 300;

/// An interaction payload, as found in an `interactive` envelope.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(tag = "type")]
pub enum Interaction {
    #[serde(rename = "block_actions")]
    BlockActions {
        user: User,
        trigger_id: String,
        #[serde(default)]
        container: Container,
        #[serde(default)]
        actions: Vec<ActionRef>,
    },
    #[serde(rename = "view_submission")]
    ViewSubmission { user: User, view: View },
    #[serde(other)]
    Other,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct User {
    pub id: String,
}

/// Where a block action happened; both fields are set for actions in a message.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
pub struct Container {
    pub channel_id: Option<String>,
    pub message_ts: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct ActionRef {
    pub action_id: String,
    #[serde(default)]
    pub value: Option<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct View {
    #[serde(default)]
    pub callback_id: String,
    #[serde(default)]
    pub private_metadata: String,
    #[serde(default)]
    pub state: ViewState,
}

/// Submitted inputs, keyed by `block_id` then `action_id`.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
pub struct ViewState {
    #[serde(default)]
    pub values: BTreeMap<String, BTreeMap<String, Value>>,
}

impl View {
    /// The text entered in the input `id` (used as both block and action id), trimmed;
    /// `None` when left empty.
    pub fn text(&self, id: &str) -> Option<&str> {
        let text = self.state.values.get(id)?.get(id)?.get("value")?.as_str()?;
        let text = text.trim();
        (!text.is_empty()).then_some(text)
    }
}

/// What a decision button carries in its `value`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ButtonValue {
    pub request: String,
    /// Set on the button that approves for exactly what was requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in: Option<Span>,
    /// Set on the button that opens the approval modal, for its hint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_duration: Option<Span>,
}

impl ButtonValue {
    pub fn encode(&self) -> String {
        serde_json::to_string(self).expect("button values are plain data")
    }

    pub fn decode(value: &str) -> Option<Self> {
        serde_json::from_str(value).ok()
    }
}

/// What a modal remembers in `private_metadata`: the request and the message to update.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModalContext {
    pub request: String,
    pub channel: String,
    pub ts: String,
}

impl ModalContext {
    pub fn encode(&self) -> String {
        serde_json::to_string(self).expect("contexts are plain data")
    }

    pub fn decode(value: &str) -> Option<Self> {
        serde_json::from_str(value).ok()
    }
}

/// The modal asking how long an approval should last.
pub fn approve_modal(context: &ModalContext, max_duration: Option<Span>) -> Value {
    let hint = match max_duration {
        Some(max) => format!("Leave empty for no expiry. The policy allows at most {max:#}."),
        None => "Leave empty for no expiry.".to_owned(),
    };
    json!({
        "type": "modal",
        "callback_id": MODAL_APPROVE,
        "private_metadata": context.encode(),
        "title": plain("Approve request"),
        "submit": plain("Approve"),
        "close": plain("Cancel"),
        "blocks": [{
            "type": "input",
            "block_id": INPUT_EXPIRY,
            "optional": true,
            "label": plain("Expires in"),
            "hint": plain(hint),
            "element": {
                "type": "plain_text_input",
                "action_id": INPUT_EXPIRY,
                "placeholder": plain("1h 30m"),
            },
        }],
    })
}

/// The modal asking why a request is denied.
pub fn deny_modal(context: &ModalContext) -> Value {
    json!({
        "type": "modal",
        "callback_id": MODAL_DENY,
        "private_metadata": context.encode(),
        "title": plain("Deny request"),
        "submit": plain("Deny"),
        "close": plain("Cancel"),
        "blocks": [{
            "type": "input",
            "block_id": INPUT_REASON,
            "optional": true,
            "label": plain("Reason"),
            "hint": plain(format!(
                "Shown to the requester. At most {REASON_MAX_CHARS} characters."
            )),
            "element": {
                "type": "plain_text_input",
                "action_id": INPUT_REASON,
                "multiline": true,
                "max_length": REASON_MAX_CHARS,
            },
        }],
    })
}

/// The acknowledgement payload that keeps a modal open and shows `message` under `input`.
pub fn modal_error(input: &str, message: impl Into<String>) -> Value {
    json!({ "response_action": "errors", "errors": { input: message.into() } })
}

fn plain(text: impl Into<String>) -> Value {
    json!({ "type": "plain_text", "text": text.into() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_actions_keep_only_what_is_needed() {
        let payload = json!({
            "type": "block_actions",
            "team": {"id": "T1", "domain": "x"},
            "user": {"id": "U0ALICE", "username": "alice", "team_id": "T1"},
            "api_app_id": "A1",
            "trigger_id": "123.456.abc",
            "container": {"type": "message", "message_ts": "1700000000.000100", "channel_id": "D0123", "is_ephemeral": false},
            "channel": {"id": "D0123", "name": "directmessage"},
            "message": {"ts": "1700000000.000100", "text": "..."},
            "response_url": "https://hooks.slack.com/actions/...",
            "actions": [{"action_id": "approve", "block_id": "decision", "type": "button", "value": "{\"request\":\"r1\"}", "action_ts": "1700000001.000000"}],
        });
        let interaction: Interaction = serde_json::from_value(payload).unwrap();
        assert_eq!(
            interaction,
            Interaction::BlockActions {
                user: User {
                    id: "U0ALICE".into()
                },
                trigger_id: "123.456.abc".into(),
                container: Container {
                    channel_id: Some("D0123".into()),
                    message_ts: Some("1700000000.000100".into()),
                },
                actions: vec![ActionRef {
                    action_id: "approve".into(),
                    value: Some("{\"request\":\"r1\"}".into()),
                }],
            }
        );
    }

    #[test]
    fn view_submissions_expose_their_inputs() {
        let payload = json!({
            "type": "view_submission",
            "user": {"id": "U0ALICE"},
            "view": {
                "id": "V1",
                "type": "modal",
                "callback_id": "approve",
                "private_metadata": "{\"request\":\"r1\",\"channel\":\"D0123\",\"ts\":\"1.2\"}",
                "state": {"values": {
                    "expiry": {"expiry": {"type": "plain_text_input", "value": "  2h "}},
                    "reason": {"reason": {"type": "plain_text_input", "value": null}},
                }},
            },
        });
        let Interaction::ViewSubmission { user, view } = serde_json::from_value(payload).unwrap()
        else {
            panic!("not a submission");
        };
        assert_eq!(user.id, "U0ALICE");
        assert_eq!(view.callback_id, "approve");
        assert_eq!(view.text("expiry"), Some("2h"));
        assert_eq!(view.text("reason"), None);
        assert_eq!(view.text("missing"), None);
        assert_eq!(
            ModalContext::decode(&view.private_metadata),
            Some(ModalContext {
                request: "r1".into(),
                channel: "D0123".into(),
                ts: "1.2".into(),
            })
        );
    }

    #[test]
    fn other_interactions_are_tolerated() {
        let interaction: Interaction =
            serde_json::from_value(json!({"type": "shortcut", "callback_id": "x"})).unwrap();
        assert_eq!(interaction, Interaction::Other);
        assert!(serde_json::from_value::<Interaction>(json!({"no": "type"})).is_err());
    }

    #[test]
    fn button_values_round_trip() {
        let with = ButtonValue {
            request: "r1".into(),
            expires_in: Some("1h 30m".parse().unwrap()),
            max_duration: None,
        };
        assert_eq!(with.encode(), r#"{"request":"r1","expires_in":"PT1H30M"}"#);
        let decoded = ButtonValue::decode(&with.encode()).unwrap();
        assert_eq!(decoded.encode(), with.encode());
        let without = ButtonValue {
            request: "r1".into(),
            expires_in: None,
            max_duration: None,
        };
        assert_eq!(without.encode(), r#"{"request":"r1"}"#);
        assert!(ButtonValue::decode("r1").is_none());
    }

    #[test]
    fn modals_carry_their_context_and_inputs() {
        let context = ModalContext {
            request: "r1".into(),
            channel: "D0123".into(),
            ts: "1.2".into(),
        };
        let approve = approve_modal(&context, Some("2h".parse().unwrap()));
        assert_eq!(approve["callback_id"], MODAL_APPROVE);
        assert_eq!(
            ModalContext::decode(approve["private_metadata"].as_str().unwrap()),
            Some(context.clone())
        );
        assert_eq!(approve["blocks"][0]["block_id"], INPUT_EXPIRY);
        assert_eq!(approve["blocks"][0]["element"]["action_id"], INPUT_EXPIRY);
        assert_eq!(approve["blocks"][0]["optional"], true);
        assert_eq!(
            approve["blocks"][0]["hint"]["text"],
            "Leave empty for no expiry. The policy allows at most 2h."
        );
        assert_eq!(
            approve_modal(&context, None)["blocks"][0]["hint"]["text"],
            "Leave empty for no expiry."
        );

        let deny = deny_modal(&context);
        assert_eq!(deny["callback_id"], MODAL_DENY);
        assert_eq!(deny["blocks"][0]["element"]["multiline"], true);
        // Slack holds the reason to a length, and the approver is told which.
        assert_eq!(deny["blocks"][0]["element"]["max_length"], 300);
        assert_eq!(
            deny["blocks"][0]["hint"]["text"],
            "Shown to the requester. At most 300 characters."
        );

        assert_eq!(
            modal_error(INPUT_EXPIRY, "too long"),
            json!({"response_action": "errors", "errors": {"expiry": "too long"}})
        );
    }
}
