//! How a permission request looks in Slack.
//!
//! One function renders a request in any state, so the message posted when the request arrives
//! and every update after a decision come from the same place. Pending requests carry the
//! buttons; decided ones carry the outcome instead.

use jiff::{Span, SpanRelativeTo, Timestamp};
use mondenkind_api::{Permission, PermissionRequest, RequestState, RequestedItem};
use serde::Serialize;
use serde_json::{Value, json};

use crate::interaction::ButtonValue;

/// `action_id` of the button that approves for exactly what was requested.
pub const ACTION_APPROVE: &str = "approve";
/// `action_id` of the button that opens the modal asking for an expiry.
pub const ACTION_APPROVE_WITH: &str = "approve_with";
/// `action_id` of the button that opens the modal asking for a denial reason.
pub const ACTION_DENY: &str = "deny";
/// `block_id` of the actions block; every button's `value` is an encoded [`ButtonValue`].
pub const DECISION_BLOCK: &str = "decision";

/// A message body: the fallback text and the blocks. Serializes into the fields
/// `chat.postMessage` and `chat.update` take.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Message {
    pub text: String,
    pub blocks: Vec<Value>,
}

/// Renders `request` as it currently stands.
pub fn render(request: &PermissionRequest) -> Message {
    let mut blocks = vec![
        json!({
            "type": "header",
            "text": plain(format!("Permission request from {}", request.environment)),
        }),
        json!({
            "type": "section",
            "fields": [
                mrkdwn(format!("*Environment*\n`{}`", request.environment)),
                mrkdwn(format!("*Requested*\n{}", date(request.requested_at))),
                mrkdwn(format!("*Requested for*\n{}", match request.requested_for {
                    Some(span) => duration(span),
                    None => "no expiry".to_owned(),
                })),
                mrkdwn(format!("*Longest allowed*\n{}", match request.max_duration {
                    Some(span) => duration(span),
                    None => "no limit".to_owned(),
                })),
            ],
        }),
        json!({
            "type": "section",
            "text": mrkdwn(format!(
                "*Asks for*\n{}",
                request
                    .items
                    .iter()
                    .map(item)
                    .collect::<Vec<_>>()
                    .join("\n")
            )),
        }),
        json!({
            "type": "section",
            "text": mrkdwn(format!("*Reason*\n{}", quote(&request.reason))),
        }),
    ];
    blocks.push(match &request.state {
        RequestState::Pending => actions(request),
        state => context(outcome(state)),
    });
    Message {
        text: format!(
            "Permission request {} from {}: {}",
            request.id,
            request.environment,
            state_name(&request.state)
        ),
        blocks,
    }
}

/// The buttons of a pending request.
fn actions(request: &PermissionRequest) -> Value {
    let mut elements = Vec::new();
    let value = ButtonValue {
        request: request.id.clone(),
        expires_in: None,
        max_duration: None,
    }
    .encode();
    if as_requested_is_allowed(request) {
        elements.push(json!({
            "type": "button",
            "action_id": ACTION_APPROVE,
            "value": ButtonValue {
                request: request.id.clone(),
                expires_in: request.requested_for,
                max_duration: None,
            }
            .encode(),
            "style": "primary",
            "text": plain(match request.requested_for {
                Some(span) => format!("Approve for {}", duration(span)),
                None => "Approve without expiry".to_owned(),
            }),
        }));
    }
    elements.push(json!({
        "type": "button",
        "action_id": ACTION_APPROVE_WITH,
        "value": ButtonValue {
            request: request.id.clone(),
            expires_in: None,
            max_duration: request.max_duration,
        }
        .encode(),
        "text": plain("Approve with expiry…"),
    }));
    elements.push(json!({
        "type": "button",
        "action_id": ACTION_DENY,
        "value": value,
        "style": "danger",
        "text": plain("Deny…"),
    }));
    json!({ "type": "actions", "block_id": DECISION_BLOCK, "elements": elements })
}

/// Whether approving for exactly `requested_for` can succeed under `max_duration`.
fn as_requested_is_allowed(request: &PermissionRequest) -> bool {
    match (request.requested_for, request.max_duration) {
        (_, None) => true,
        (None, Some(_)) => false,
        (Some(requested), Some(max)) => requested
            .compare((max, SpanRelativeTo::days_are_24_hours()))
            .is_ok_and(|order| order.is_le()),
    }
}

fn outcome(state: &RequestState) -> String {
    match state {
        RequestState::Pending => unreachable!("pending requests render buttons"),
        RequestState::Approved { by, at, expires_at } => format!(
            ":white_check_mark: Approved by {by} on {}, {}",
            date(*at),
            match expires_at {
                Some(expires_at) => format!("expires {}", date(*expires_at)),
                None => "never expires".to_owned(),
            }
        ),
        RequestState::Denied {
            by,
            at,
            denial_reason,
        } => format!(
            ":no_entry: Denied by {by} on {}{}",
            date(*at),
            match denial_reason {
                Some(reason) => format!(": {reason}"),
                None => String::new(),
            }
        ),
        RequestState::Expired => ":hourglass: Expired without a decision".to_owned(),
        RequestState::Revoked { by, at } => {
            format!(
                ":leftwards_arrow_with_hook: Revoked by {by} on {}",
                date(*at)
            )
        }
    }
}

fn state_name(state: &RequestState) -> &'static str {
    match state {
        RequestState::Pending => "pending",
        RequestState::Approved { .. } => "approved",
        RequestState::Denied { .. } => "denied",
        RequestState::Expired => "expired",
        RequestState::Revoked { .. } => "revoked",
    }
}

fn item(item: &RequestedItem) -> String {
    match item {
        RequestedItem::Set(id) => format!("• permission set `{id}`"),
        RequestedItem::Permission(Permission::Domain(matcher)) => {
            format!("• domain `{matcher}`")
        }
        RequestedItem::Permission(Permission::Http {
            domain,
            methods,
            paths,
        }) => {
            let mut text = format!("• http `{domain}`");
            if let Some(methods) = methods {
                text.push_str(&format!(" {}", methods.join(",")));
            }
            if let Some(paths) = paths {
                text.push_str(&format!(" `{}`", paths.join("`, `")));
            }
            text
        }
        RequestedItem::Permission(Permission::Secret { name, scope }) if scope.is_empty() => {
            format!("• secret `{name}`")
        }
        RequestedItem::Permission(Permission::Secret { name, scope }) => {
            let pairs: Vec<String> = scope.iter().map(|(k, v)| format!("{k}={v}")).collect();
            format!("• secret `{name}` {{{}}}", pairs.join(", "))
        }
        RequestedItem::Permission(Permission::Mcp { server, tools }) => match tools {
            Some(tools) => format!("• mcp `{server}` `{}`", tools.join("`, `")),
            None => format!("• mcp `{server}` (every tool)"),
        },
        RequestedItem::Permission(Permission::Tcp { domain, ports }) => {
            format!("• tcp `{domain}` ports `{}`", ports.join("`, `"))
        }
        RequestedItem::Permission(Permission::Gcp { role }) => format!("• gcp role `{role}`"),
        RequestedItem::Permission(Permission::GcpHost { domain }) => {
            format!("• gcp host `{domain}` (credentials pinned)")
        }
        RequestedItem::Permission(Permission::Jwt { audience }) => {
            format!("• jwt for `{audience}` (a token saying who the environment is)")
        }
        RequestedItem::Permission(Permission::Environment {
            owner,
            environment,
            ports,
        }) => match environment {
            Some(environment) => format!(
                "• environment `{environment}` of `{owner}` ports `{}`",
                ports.join("`, `")
            ),
            None => format!(
                "• every environment of `{owner}` ports `{}`",
                ports.join("`, `")
            ),
        },
    }
}

/// A timestamp shown in the reader's time zone, with an RFC 3339 fallback.
fn date(at: Timestamp) -> String {
    format!(
        "<!date^{}^{{date_short_pretty}} {{time}}|{at}>",
        at.as_second()
    )
}

/// A span in the friendly form, as in `1h 30m`.
fn duration(span: Span) -> String {
    format!("{span:#}")
}

fn quote(text: &str) -> String {
    if text.trim().is_empty() {
        return "_(no reason given)_".to_owned();
    }
    text.lines()
        .map(|line| format!("> {line}"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn plain(text: impl Into<String>) -> Value {
    json!({ "type": "plain_text", "text": text.into() })
}

fn mrkdwn(text: impl Into<String>) -> Value {
    json!({ "type": "mrkdwn", "text": text.into() })
}

fn context(text: String) -> Value {
    json!({ "type": "context", "elements": [mrkdwn(text)] })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(state: RequestState) -> PermissionRequest {
        PermissionRequest {
            id: "r1".into(),
            environment: "dev".into(),
            owner: None,
            items: vec![
                RequestedItem::Set("prod".into()),
                RequestedItem::Permission(Permission::Domain("*.npmjs.org".into())),
            ],
            reason: "deploy\nsecond line".into(),
            requested_for: Some("1h 30m".parse().unwrap()),
            requested_at: "2026-11-06T10:00:00Z".parse().unwrap(),
            max_duration: Some("2h".parse().unwrap()),
            state,
        }
    }

    fn buttons(message: &Message) -> Vec<(String, String, String)> {
        let actions = message
            .blocks
            .iter()
            .find(|b| b["type"] == "actions")
            .expect("an actions block");
        assert_eq!(actions["block_id"], DECISION_BLOCK);
        actions["elements"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| {
                (
                    e["action_id"].as_str().unwrap().to_owned(),
                    e["value"].as_str().unwrap().to_owned(),
                    e["text"]["text"].as_str().unwrap().to_owned(),
                )
            })
            .collect()
    }

    fn all_text(message: &Message) -> String {
        serde_json::to_string(&message.blocks).unwrap()
    }

    #[test]
    fn pending_requests_show_three_buttons_naming_the_request() {
        let message = render(&request(RequestState::Pending));
        assert_eq!(
            buttons(&message),
            vec![
                (
                    "approve".into(),
                    r#"{"request":"r1","expires_in":"PT1H30M"}"#.into(),
                    "Approve for 1h 30m".into()
                ),
                (
                    "approve_with".into(),
                    r#"{"request":"r1","max_duration":"PT2H"}"#.into(),
                    "Approve with expiry…".into()
                ),
                ("deny".into(), r#"{"request":"r1"}"#.into(), "Deny…".into()),
            ]
        );
        assert_eq!(message.text, "Permission request r1 from dev: pending");
        let text = all_text(&message);
        assert!(text.contains("permission set `prod`"), "{text}");
        assert!(text.contains("domain `*.npmjs.org`"), "{text}");
        assert!(text.contains("> deploy\\n> second line"), "{text}");
        assert!(
            text.contains("<!date^1793959200^{date_short_pretty} {time}|2026-11-06T10:00:00Z>"),
            "{text}"
        );
        assert!(text.contains("*Longest allowed*\\n2h"), "{text}");
    }

    #[test]
    fn approving_as_requested_is_offered_only_when_it_can_succeed() {
        let mut too_long = request(RequestState::Pending);
        too_long.requested_for = Some("3h".parse().unwrap());
        let ids: Vec<_> = buttons(&render(&too_long))
            .into_iter()
            .map(|(id, _, _)| id)
            .collect();
        assert_eq!(ids, vec!["approve_with", "deny"]);

        let mut no_expiry_with_limit = request(RequestState::Pending);
        no_expiry_with_limit.requested_for = None;
        let ids: Vec<_> = buttons(&render(&no_expiry_with_limit))
            .into_iter()
            .map(|(id, _, _)| id)
            .collect();
        assert_eq!(ids, vec!["approve_with", "deny"]);

        let mut no_expiry_no_limit = request(RequestState::Pending);
        no_expiry_no_limit.requested_for = None;
        no_expiry_no_limit.max_duration = None;
        let labels: Vec<_> = buttons(&render(&no_expiry_no_limit))
            .into_iter()
            .map(|(_, _, label)| label)
            .collect();
        assert_eq!(labels[0], "Approve without expiry");
        let text = all_text(&render(&no_expiry_no_limit));
        assert!(text.contains("*Requested for*\\nno expiry"), "{text}");
        assert!(text.contains("*Longest allowed*\\nno limit"), "{text}");
    }

    #[test]
    fn decided_requests_show_the_outcome_instead_of_buttons() {
        let at: Timestamp = "2026-11-06T10:05:00Z".parse().unwrap();
        let cases = [
            (
                RequestState::Approved {
                    by: "alice".into(),
                    at,
                    expires_at: Some("2026-11-06T11:05:00Z".parse().unwrap()),
                },
                "approved",
                "Approved by alice on <!date^1793959500^",
            ),
            (
                RequestState::Approved {
                    by: "alice".into(),
                    at,
                    expires_at: None,
                },
                "approved",
                "never expires",
            ),
            (
                RequestState::Denied {
                    by: "alice".into(),
                    at,
                    denial_reason: Some("not now".into()),
                },
                "denied",
                "Denied by alice on <!date^1793959500^{date_short_pretty} {time}|2026-11-06T10:05:00Z>: not now",
            ),
            (
                RequestState::Expired,
                "expired",
                "Expired without a decision",
            ),
            (
                RequestState::Revoked {
                    by: "alice".into(),
                    at,
                },
                "revoked",
                "Revoked by alice",
            ),
        ];
        for (state, name, expected) in cases {
            let message = render(&request(state));
            assert!(
                !message.blocks.iter().any(|b| b["type"] == "actions"),
                "{name} has buttons"
            );
            assert_eq!(
                message.text,
                format!("Permission request r1 from dev: {name}")
            );
            let context = message.blocks.last().unwrap();
            assert_eq!(context["type"], "context");
            let text = context["elements"][0]["text"].as_str().unwrap();
            assert!(text.contains(expected), "{name}: {text}");
        }
    }

    #[test]
    fn an_empty_reason_is_marked() {
        let mut request = request(RequestState::Pending);
        request.reason = "  ".into();
        assert!(all_text(&render(&request)).contains("_(no reason given)_"));
    }
}
