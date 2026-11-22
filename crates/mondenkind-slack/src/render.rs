//! How a permission request looks in Slack.
//!
//! One function renders a request in any state, so the message posted when the request arrives
//! and every update after a decision come from the same place. Pending requests carry the
//! buttons; decided ones carry the outcome instead.
//!
//! Most of what a request says is written by the environment that asks: the reason, and what
//! it asks for (a regular expression, a path, a tool's name). None of it is Slack's syntax
//! here. A message that reaches a channel must not mention the channel because a reason says
//! `<!channel>`, and an approver must see what is asked as it is, so every piece goes through
//! [`escape`], or through [`code`] when it is a value.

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
                mrkdwn(format!("*Environment*\n{}", code(&request.environment))),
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
            escape(&request.id),
            escape(&request.environment),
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

/// The emoji are the characters themselves, which are shown whatever Slack is told about
/// reading the text.
fn outcome(state: &RequestState) -> String {
    match state {
        RequestState::Pending => unreachable!("pending requests render buttons"),
        RequestState::Approved { by, at, expires_at } => format!(
            "\u{2705} Approved by {} on {}, {}",
            escape(by),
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
            "\u{26d4} Denied by {} on {}{}",
            escape(by),
            date(*at),
            match denial_reason {
                Some(reason) => format!(": {}", escape(reason)),
                None => String::new(),
            }
        ),
        RequestState::Expired => "\u{231b} Expired without a decision".to_owned(),
        RequestState::Revoked { by, at } => {
            format!(
                "\u{21a9}\u{fe0f} Revoked by {} on {}",
                escape(by),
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
        RequestedItem::Set(id) => format!("• permission set {}", code(id)),
        RequestedItem::Permission(Permission::Domain(matcher)) => {
            format!("• domain {}", code(matcher))
        }
        RequestedItem::Permission(Permission::Http {
            domain,
            methods,
            paths,
        }) => {
            let mut text = format!("• http {}", code(domain));
            if let Some(methods) = methods {
                text.push_str(&format!(" {}", code(&methods.join(","))));
            }
            if let Some(paths) = paths {
                text.push_str(&format!(" {}", codes(paths)));
            }
            text
        }
        RequestedItem::Permission(Permission::Secret { name, scope }) if scope.is_empty() => {
            format!("• secret {}", code(name))
        }
        RequestedItem::Permission(Permission::Secret { name, scope }) => {
            let pairs: Vec<String> = scope
                .iter()
                .map(|(k, v)| code(&format!("{k}={v}")))
                .collect();
            format!("• secret {} {{{}}}", code(name), pairs.join(", "))
        }
        RequestedItem::Permission(Permission::Mcp { server, tools }) => match tools {
            Some(tools) => format!("• mcp {} {}", code(server), codes(tools)),
            None => format!("• mcp {} (every tool)", code(server)),
        },
        RequestedItem::Permission(Permission::Tcp { domain, ports }) => {
            format!("• tcp {} ports {}", code(domain), codes(ports))
        }
        RequestedItem::Permission(Permission::Gcp { role }) => {
            format!("• gcp role {}", code(role))
        }
        RequestedItem::Permission(Permission::GcpHost { domain }) => {
            format!("• gcp host {} (credentials pinned)", code(domain))
        }
        RequestedItem::Permission(Permission::Jwt { audience }) => {
            format!(
                "• jwt for {} (a token saying who the environment is)",
                code(audience)
            )
        }
        RequestedItem::Permission(Permission::Environment {
            owner,
            environment,
            ports,
        }) => match environment {
            Some(environment) => format!(
                "• environment {} of {} ports {}",
                code(environment),
                code(owner),
                codes(ports)
            ),
            None => format!(
                "• every environment of {} ports {}",
                code(owner),
                codes(ports)
            ),
        },
        RequestedItem::Permission(Permission::Warpgate { role }) => {
            format!("• warpgate role {}", code(role))
        }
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

/// Text that stands for itself in Slack's `mrkdwn`. Slack reads mentions (`<!channel>`,
/// `<@U…>`), links (`<https://…|label>`) and dates out of `&`, `<` and `>`; written as
/// entities the three are shown and are nothing more.
pub(crate) fn escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            c => escaped.push(c),
        }
    }
    escaped
}

/// A value in a code span, on one line: a name, a regular expression, a path. It is shown in
/// printable ASCII, and anything else is written the way Rust writes it (`\n`, `\u{202e}`).
/// So is a backtick (`\u{60}`): a code span ends at the next one and has no way to hold
/// one. Nothing in a value ends its span or its line, turns the text that follows around, or
/// is there without being seen, and what an approver reads is what is asked.
fn code(value: &str) -> String {
    let mut span = String::with_capacity(value.len() + 2);
    span.push('`');
    for c in value.chars() {
        match c {
            '&' => span.push_str("&amp;"),
            '<' => span.push_str("&lt;"),
            '>' => span.push_str("&gt;"),
            '`' => span.extend(c.escape_unicode()),
            ' '..='~' => span.push(c),
            c => span.extend(c.escape_default()),
        }
    }
    span.push('`');
    span
}

/// Each value in a code span of its own.
fn codes(values: &[String]) -> String {
    values
        .iter()
        .map(|value| code(value))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Whatever ends a line somewhere: a reason is quoted line by line, and none of its lines
/// may stand outside the quote.
fn is_line_break(c: char) -> bool {
    matches!(
        c,
        '\n' | '\r' | '\u{b}' | '\u{c}' | '\u{85}' | '\u{2028}' | '\u{2029}'
    )
}

/// The reason, every line of it in a quote.
fn quote(text: &str) -> String {
    if text.trim().is_empty() {
        return "_(no reason given)_".to_owned();
    }
    text.replace("\r\n", "\n")
        .trim_end_matches(is_line_break)
        .split(is_line_break)
        .map(|line| {
            let line: String = line
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect();
            format!("> {}", escape(&line))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn plain(text: impl Into<String>) -> Value {
    json!({ "type": "plain_text", "text": text.into() })
}

/// Text in Slack's `mrkdwn`, taken as it is written (`verbatim`): Slack makes no link or
/// mention of its own out of plain words (an address, `@channel`, `#general`), and still
/// reads what is written out for it, as the dates here are.
fn mrkdwn(text: impl Into<String>) -> Value {
    json!({ "type": "mrkdwn", "text": text.into(), "verbatim": true })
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

    /// The text of every `mrkdwn` object in `value`, each of which must be taken as written;
    /// `plain_text` knows no such setting and must not carry it.
    fn mrkdwn_texts(value: &Value, found: &mut Vec<String>) {
        match value {
            Value::Array(items) => items.iter().for_each(|item| mrkdwn_texts(item, found)),
            Value::Object(fields) => {
                match fields.get("type").and_then(Value::as_str) {
                    Some("mrkdwn") => {
                        assert_eq!(fields["verbatim"], true, "{value}");
                        found.push(fields["text"].as_str().unwrap().to_owned());
                    }
                    Some("plain_text") => assert!(!fields.contains_key("verbatim"), "{value}"),
                    _ => {}
                }
                fields.values().for_each(|field| mrkdwn_texts(field, found));
            }
            _ => {}
        }
    }

    /// The text of the section that starts with `label`.
    fn section(message: &Message, label: &str) -> String {
        message
            .blocks
            .iter()
            .filter_map(|block| block["text"]["text"].as_str())
            .find(|text| text.starts_with(label))
            .unwrap_or_else(|| panic!("no section {label}"))
            .to_owned()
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

    #[test]
    fn nothing_a_request_carries_is_slack_syntax() {
        // A mention of everyone, of one person, a link under another label, a date, and the
        // character entities are written with.
        let hostile =
            "<!channel> <@U0BOSS> <https://evil.example|docs> <!date^1^{date}|now> &amp; @here";
        let at: Timestamp = "2026-11-06T10:05:00Z".parse().unwrap();
        let written = |state: RequestState| {
            let mut request = request(state);
            request.reason = format!("{hostile}\nand again {hostile}");
            request.items = vec![
                RequestedItem::Permission(Permission::Domain(format!("regex:{hostile}"))),
                RequestedItem::Permission(Permission::Http {
                    domain: format!("regex:{hostile}"),
                    methods: Some(vec!["A&B".into(), "<!HERE>".into()]),
                    paths: Some(vec![format!("/{hostile}"), "/b".into()]),
                }),
                RequestedItem::Permission(Permission::Secret {
                    name: hostile.into(),
                    scope: Default::default(),
                }),
                RequestedItem::Permission(Permission::Secret {
                    name: "user:alice/app".into(),
                    scope: [(hostile.to_owned(), hostile.to_owned())].into(),
                }),
                RequestedItem::Permission(Permission::Mcp {
                    server: hostile.into(),
                    tools: Some(vec![hostile.into()]),
                }),
                RequestedItem::Permission(Permission::Mcp {
                    server: hostile.into(),
                    tools: None,
                }),
                RequestedItem::Permission(Permission::Tcp {
                    domain: hostile.into(),
                    ports: vec![hostile.into()],
                }),
                RequestedItem::Permission(Permission::Gcp {
                    role: hostile.into(),
                }),
                RequestedItem::Permission(Permission::GcpHost {
                    domain: hostile.into(),
                }),
                RequestedItem::Permission(Permission::Jwt {
                    audience: hostile.into(),
                }),
                RequestedItem::Permission(Permission::Environment {
                    owner: hostile.into(),
                    environment: Some(hostile.into()),
                    ports: vec![hostile.into()],
                }),
                RequestedItem::Permission(Permission::Environment {
                    owner: hostile.into(),
                    environment: None,
                    ports: vec![hostile.into()],
                }),
                RequestedItem::Set(hostile.into()),
            ];
            request.environment = hostile.into();
            request.id = hostile.into();
            request
        };
        let states = [
            RequestState::Pending,
            RequestState::Approved {
                by: hostile.into(),
                at,
                expires_at: Some(at),
            },
            RequestState::Denied {
                by: hostile.into(),
                at,
                denial_reason: Some(hostile.into()),
            },
            RequestState::Revoked {
                by: hostile.into(),
                at,
            },
        ];
        for state in states {
            let request = written(state);
            let message = render(&request);
            let mut texts = vec![message.text.clone()];
            mrkdwn_texts(&Value::Array(message.blocks.clone()), &mut texts);
            // Fields, what is asked, the reason, and the outcome of a decided request.
            assert!(texts.len() >= 7, "{texts:?}");
            for text in texts {
                // Slack's syntax here is what ProxyBox writes itself, the dates and the mark
                // that starts a quoted line, and nothing else: no other `<` or `>` is left,
                // and every `&` starts an entity.
                let rest = text
                    .replace(&date(request.requested_at), "")
                    .replace(&date(at), "")
                    .lines()
                    .map(|line| line.strip_prefix("> ").unwrap_or(line))
                    .collect::<Vec<_>>()
                    .join("\n");
                assert!(!rest.contains(['<', '>']), "{text}");
                for (position, _) in rest.match_indices('&') {
                    let entity = &rest[position..];
                    assert!(
                        ["&amp;", "&lt;", "&gt;"]
                            .iter()
                            .any(|known| entity.starts_with(known)),
                        "{text}"
                    );
                }
                // What was written is there to be read.
                assert!(
                    text.contains("&lt;!channel&gt;") || !text.contains("channel"),
                    "{text}"
                );
            }
        }
        // As the approver reads it: the entities are shown as the characters they stand for.
        let message = render(&written(RequestState::Pending));
        assert!(
            section(&message, "*Reason*").starts_with(
                "*Reason*\n> &lt;!channel&gt; &lt;@U0BOSS&gt; &lt;https://evil.example|docs&gt; &lt;!date^1^{date}|now&gt; &amp;amp; @here\n> and again &lt;!channel&gt;"
            ),
            "{}",
            section(&message, "*Reason*")
        );
        assert!(
            section(&message, "*Asks for*").contains(
                "• http `regex:&lt;!channel&gt; &lt;@U0BOSS&gt; &lt;https://evil.example|docs&gt; &lt;!date^1^{date}|now&gt; &amp;amp; @here` `A&amp;B,&lt;!HERE&gt;` `/&lt;!channel&gt;"
            ),
            "{}",
            section(&message, "*Asks for*")
        );
    }

    #[test]
    fn a_value_stays_in_its_code_span_and_on_its_line() {
        let shown = |value: &str| {
            let mut request = request(RequestState::Pending);
            request.items = vec![RequestedItem::Permission(Permission::Domain(value.into()))];
            section(&render(&request), "*Asks for*")
        };
        // As it is, where nothing in it is in the way: what a pattern is written with stays.
        assert_eq!(
            shown(r#"regex:(docs|api)\.example\.(com|org) *_~'"\"#),
            r#"*Asks for*
• domain `regex:(docs|api)\.example\.(com|org) *_~'"\`"#
        );
        // A backtick would end the span, and the words after it would read as ProxyBox's own
        // beside a shorter pattern; a line break would start what looks like another item.
        assert_eq!(
            shown("regex:docs` (read only) `|.*\n• permission set `prod`"),
            r"*Asks for*
• domain `regex:docs\u{60} (read only) \u{60}|.*\n\u{2022} permission set \u{60}prod\u{60}`"
        );
        // What is not printable ASCII is written out: a character that turns the text after
        // it around, one that takes no room, one that is no line break to Rust and is one
        // elsewhere, and letters of other scripts, which a look-alike may be among.
        assert_eq!(
            shown("regex:a\u{202e}b\u{200b}c\u{2028}d\re\tf\u{7f}g\u{430}"),
            r"*Asks for*
• domain `regex:a\u{202e}b\u{200b}c\u{2028}d\re\tf\u{7f}g\u{430}`"
        );
        // Each value in a span of its own, the methods in one.
        let mut request = request(RequestState::Pending);
        request.items = vec![
            RequestedItem::Permission(Permission::Http {
                domain: "api.example.com".into(),
                methods: Some(vec!["GET".into(), "HEAD".into()]),
                paths: Some(vec!["/v1/**".into(), "/a`b".into()]),
            }),
            RequestedItem::Permission(Permission::Secret {
                name: "user:alice/github-app".into(),
                scope: [
                    ("permissions".to_owned(), "contents=read".to_owned()),
                    ("repositories".to_owned(), "acme/*,other/*".to_owned()),
                ]
                .into(),
            }),
            RequestedItem::Permission(Permission::Mcp {
                server: "notes".into(),
                tools: Some(vec!["search".into(), "read_page".into()]),
            }),
            RequestedItem::Permission(Permission::Tcp {
                domain: "db.example.com".into(),
                ports: vec!["5432".into(), "6000-6010".into()],
            }),
        ];
        assert_eq!(
            section(&render(&request), "*Asks for*"),
            r"*Asks for*
• http `api.example.com` `GET,HEAD` `/v1/**`, `/a\u{60}b`
• secret `user:alice/github-app` {`permissions=contents=read`, `repositories=acme/*,other/*`}
• mcp `notes` `search`, `read_page`
• tcp `db.example.com` ports `5432`, `6000-6010`"
        );
    }

    #[test]
    fn every_line_of_a_reason_is_in_the_quote() {
        let quoted = |reason: &str| {
            let mut request = request(RequestState::Pending);
            request.reason = reason.into();
            section(&render(&request), "*Reason*")
        };
        // Whatever ends a line somewhere ends one here, and the next line is quoted too.
        assert_eq!(
            quoted("one\r\ntwo\rthree\u{2028}four\u{2029}five\u{85}six\u{b}seven\u{c}eight\n\n"),
            "*Reason*\n> one\n> two\n> three\n> four\n> five\n> six\n> seven\n> eight"
        );
        // An empty line stays one, and a line that starts as a quote of its own is text.
        assert_eq!(
            quoted("first\n\n> *Asks for*\n• nothing else"),
            "*Reason*\n> first\n> \n> &gt; *Asks for*\n> • nothing else"
        );
        // Other characters that are not to be seen take the room of a space; a reason is
        // written in any language.
        assert_eq!(
            quoted("npm\tinstall\u{1b}[31m が失敗する"),
            "*Reason*\n> npm install [31m が失敗する"
        );
    }

    #[test]
    fn a_denial_reason_is_text_too() {
        let message = render(&request(RequestState::Denied {
            by: "alice".into(),
            at: "2026-11-06T10:05:00Z".parse().unwrap(),
            denial_reason: Some("use <1h & ask <!here>".into()),
        }));
        let outcome = message.blocks.last().unwrap()["elements"][0]["text"]
            .as_str()
            .unwrap();
        assert!(
            outcome.ends_with(": use &lt;1h &amp; ask &lt;!here&gt;"),
            "{outcome}"
        );
        assert!(
            outcome.starts_with("\u{26d4} Denied by alice on <!date^"),
            "{outcome}"
        );
    }
}
