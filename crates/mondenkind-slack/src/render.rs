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
//!
//! A message has room for only so much. Slack takes 3000 characters as the text of a section
//! and does not say how it counts them, or how much a message may hold in all. So bytes are
//! counted here, of the text as it is sent: they are never fewer than the characters, however
//! those are counted. What is asked for goes into two sections, every item on a line that is
//! whole, and the reason into one; with everything at its longest the texts of a message
//! stay under 12,000 bytes. [`fits`] says whether a request has that room. [`render`] does
//! not fail for one that has not, as a store may keep one from before: it shows what has
//! room and says what is left out, and offers no way to approve then, since nobody is to
//! approve what they were not shown. The names in a message (an environment's, a user's,
//! the request's own) are identifiers, of 64 bytes at most where they are made, and have
//! their room by that.
//!
//! A request that declares a temporary secret is approved by giving the secret's value, on
//! the approver's own device, and never in Slack. Its message has no buttons that approve;
//! it says what to run instead, and where the value would go, for the approver to look at
//! before they give it.

use std::fmt;

use jiff::{Span, SpanRelativeTo, Timestamp};
use mondenkind_api::{Permission, PermissionRequest, RequestState, RequestedItem};
use serde::Serialize;
use serde_json::{Value, json};

use crate::interaction::{ButtonValue, REASON_MAX_CHARS};

/// `action_id` of the button that approves for exactly what was requested.
pub const ACTION_APPROVE: &str = "approve";
/// `action_id` of the button that opens the modal asking for an expiry.
pub const ACTION_APPROVE_WITH: &str = "approve_with";
/// `action_id` of the button that opens the modal asking for a denial reason.
pub const ACTION_DENY: &str = "deny";
/// `block_id` of the actions block; every button's `value` is an encoded [`ButtonValue`].
pub const DECISION_BLOCK: &str = "decision";

/// The most Slack takes as the text of a section: 3000 characters, against which bytes are
/// counted here.
const SECTION: usize = 3000;
/// How many sections what is asked for is laid out in.
const ITEM_SECTIONS: usize = 2;
/// The room of a denial's reason in the line that says how a request ended. Whatever the
/// modal that asks for the reason takes has room here: a character is five bytes at most as
/// it is shown, which an `&` is.
pub(crate) const DENIAL_REASON: usize = 1500;
const _: () = assert!(REASON_MAX_CHARS * 5 <= DENIAL_REASON);
/// About as much of a button's label as Slack shows.
const BUTTON_LABEL: usize = 30;
/// Stands where a text ends before its end.
const ELLIPSIS: &str = "\u{2026}";
/// What the first of the sections saying what is asked for starts with.
const ASKS_FOR: &str = "*Asks for*";
/// What the reason's section starts with.
const REASON: &str = "*Reason*\n";

/// A message body: the fallback text and the blocks. Serializes into the fields
/// `chat.postMessage` and `chat.update` take.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Message {
    pub text: String,
    pub blocks: Vec<Value>,
}

/// Renders `request` as it currently stands.
pub fn render(request: &PermissionRequest) -> Message {
    let layout = Layout::of(request);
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
    ];
    blocks.extend(
        layout
            .asks
            .into_iter()
            .map(|text| json!({ "type": "section", "text": mrkdwn(text) })),
    );
    blocks.push(json!({ "type": "section", "text": mrkdwn(layout.reason) }));
    if let Some(left_out) = &layout.left_out {
        blocks.push(context(left_out.notice(request)));
    }
    match &request.state {
        RequestState::Pending if declares_secret(request) => {
            blocks.push(context(fill_notice(request)));
            blocks.push(actions(request, false));
        }
        RequestState::Pending => blocks.push(actions(request, layout.left_out.is_none())),
        state => blocks.push(context(outcome(state))),
    }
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

/// Whether `request` has room in a message: everything it asks for, and its reason to the
/// end. It is laid out as [`render`] lays it out, so that what is said here holds for what
/// is posted.
pub fn fits(request: &PermissionRequest) -> Result<(), TooLong> {
    match Layout::of(request).left_out {
        None => Ok(()),
        Some(left_out) => Err(left_out),
    }
}

/// What of a request has no room in a message. It reads as an answer to whoever asked: what
/// is too long, by the measure it is held to, and what to do about it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TooLong {
    /// The items, when not all of them are shown.
    items: Option<ItemsLeftOut>,
    /// How long the reason is as it is shown, when that is more than its room.
    reason: Option<usize>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ItemsLeftOut {
    /// How many items are shown: the first ones, up to the one that has no room.
    shown: usize,
    /// How many the request has.
    asked: usize,
    /// How long the line of the first item left out is.
    next: usize,
}

impl fmt::Display for TooLong {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut parts = Vec::new();
        if let Some(items) = &self.items {
            // An item longer than a section has no room wherever it stands; any other is
            // left out because of the ones before it.
            parts.push(if items.next > SECTION {
                format!(
                    "item {} takes {} bytes as an approver is shown it, and at most {SECTION} fit",
                    items.shown + 1,
                    items.next
                )
            } else {
                format!(
                    "only the first {} of {} items fit in the message an approver is shown; \
                     ask for the others in a request of their own",
                    items.shown, items.asked
                )
            });
        }
        if let Some(len) = self.reason {
            parts.push(format!(
                "the reason takes {len} bytes as an approver is shown it, and at most {} fit",
                SECTION - REASON.len()
            ));
        }
        f.write_str(&parts.join("; "))
    }
}

impl std::error::Error for TooLong {}

impl TooLong {
    /// What an approver reads under a request that is not shown whole.
    fn notice(&self, request: &PermissionRequest) -> String {
        let mut parts = Vec::new();
        if let Some(items) = &self.items {
            parts.push(format!(
                "{} of {} items asked for",
                items.asked - items.shown,
                items.asked
            ));
        }
        if self.reason.is_some() {
            parts.push("part of the reason".to_owned());
        }
        format!(
            "\u{26a0}\u{fe0f} This request is longer than a message holds. Not shown here: {}.{} \
             Its id is {}.",
            parts.join(", "),
            match request.state {
                RequestState::Pending => " It cannot be approved here.",
                _ => "",
            },
            code(&request.id)
        )
    }
}

/// What a request says in the words of whoever asks, in the room a message has for it.
struct Layout {
    /// The sections that say what is asked for: the items in their order, each on a line
    /// that is whole.
    asks: Vec<String>,
    /// The section that gives the reason.
    reason: String,
    /// What has no room, when not everything has.
    left_out: Option<TooLong>,
}

impl Layout {
    fn of(request: &PermissionRequest) -> Self {
        let mut asks = vec![ASKS_FOR.to_owned()];
        let mut items = None;
        for (shown, line) in request.items.iter().map(item).enumerate() {
            let section = asks.last_mut().expect("there is a section from the start");
            if section.len() + 1 + line.len() <= SECTION {
                section.push('\n');
                section.push_str(&line);
            } else if asks.len() < ITEM_SECTIONS && line.len() <= SECTION {
                asks.push(line);
            } else {
                items = Some(ItemsLeftOut {
                    shown,
                    asked: request.items.len(),
                    next: line.len(),
                });
                break;
            }
        }
        if items.as_ref().is_some_and(|items| items.shown == 0) {
            asks[0].push_str("\n_(not shown)_");
        }
        let quoted = quote(&request.reason, SECTION - REASON.len());
        let reason = quoted.is_cut().then_some(quoted.len);
        Self {
            asks,
            reason: format!("{REASON}{}", quoted.text),
            left_out: (items.is_some() || reason.is_some()).then_some(TooLong { items, reason }),
        }
    }
}

/// The buttons of a pending request. The ones that approve are there for a request that is
/// shown `whole`, and for no other.
fn actions(request: &PermissionRequest, whole: bool) -> Value {
    let mut elements = Vec::new();
    let value = ButtonValue {
        request: request.id.clone(),
        expires_in: None,
        max_duration: None,
    }
    .encode();
    if whole && as_requested_is_allowed(request) {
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
                Some(span) => approve_label(span),
                None => "Approve without expiry".to_owned(),
            }),
        }));
    }
    if whole {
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
    }
    elements.push(json!({
        "type": "button",
        "action_id": ACTION_DENY,
        "value": value,
        "style": "danger",
        "text": plain("Deny…"),
    }));
    json!({ "type": "actions", "block_id": DECISION_BLOCK, "elements": elements })
}

/// Whether `request` declares a temporary secret: then giving its value approves it, which
/// is not done in Slack.
fn declares_secret(request: &PermissionRequest) -> bool {
    request
        .items
        .iter()
        .any(|item| matches!(item, RequestedItem::TemporarySecret { .. }))
}

/// What an approver of a request that declares a temporary secret does instead of clicking.
fn fill_notice(request: &PermissionRequest) -> String {
    format!(
        "\u{1f511} Giving the secret's value is what approves this request, and it is not given here. \
         On your own device: {}. It shows where the value goes before it reads the value; \
         give a token that does no more than this needs, and is short-lived.",
        code(&format!("mondenkind user secret fill {}", request.id))
    )
}

/// The label of the button that approves for the time asked. Slack shows about thirty
/// characters of a label, and a time that would end in the middle is not named: it is read
/// in full above the buttons.
fn approve_label(requested_for: Span) -> String {
    let label = format!("Approve for {}", duration(requested_for));
    if label.len() <= BUTTON_LABEL {
        label
    } else {
        "Approve as requested".to_owned()
    }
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
                Some(reason) => format!(": {}", shown_denial_reason(reason).text),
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
        RequestState::Released { at } => {
            format!(
                "\u{21a9}\u{fe0f} Given back by the environment on {}",
                date(*at)
            )
        }
    }
}

/// The reason given for denying a request, in the room it has.
fn shown_denial_reason(reason: &str) -> Bounded {
    let mut shown = Bounded::new(DENIAL_REASON);
    reason.chars().for_each(|c| shown.push_char(c));
    shown
}

/// How long a reason given for denying a request is as it is shown, when that is more than
/// the room it has: [`DENIAL_REASON`] bytes.
pub(crate) fn denial_reason_too_long(reason: &str) -> Option<usize> {
    let shown = shown_denial_reason(reason);
    shown.is_cut().then_some(shown.len)
}

fn state_name(state: &RequestState) -> &'static str {
    match state {
        RequestState::Pending => "pending",
        RequestState::Approved { .. } => "approved",
        RequestState::Denied { .. } => "denied",
        RequestState::Expired => "expired",
        RequestState::Revoked { .. } => "revoked",
        RequestState::Released { .. } => "released",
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
        RequestedItem::Permission(Permission::Egress { name }) => {
            format!("• egress {}", code(name))
        }
        RequestedItem::Permission(Permission::Cloudsql { instance }) => {
            format!(
                "• cloudsql {} (connections through its connectors)",
                code(instance)
            )
        }
        // Where the value goes is what the approver is to look at: the environment chose it.
        RequestedItem::TemporarySecret {
            name,
            readable,
            inject,
        } => {
            let mut uses: Vec<String> = inject
                .iter()
                .map(|target| {
                    let mut text = format!(
                        "\u{26a0}\u{fe0f} *sent to {}* in {}",
                        code(&target.domain),
                        code(&target.header)
                    );
                    if let Some(format) = &target.format {
                        text.push_str(&format!(" as {}", code(format)));
                    }
                    text
                })
                .collect();
            if *readable {
                uses.push("\u{26a0}\u{fe0f} *read by the environment*".to_owned());
            }
            format!(
                "• temporary secret {}, its value from you: {}",
                code(name),
                uses.join("; ")
            )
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
        match entity(c) {
            Some(entity) => escaped.push_str(entity),
            None => escaped.push(c),
        }
    }
    escaped
}

/// The entity that stands for `c`, where `c` is one of the three Slack reads its syntax
/// out of.
fn entity(c: char) -> Option<&'static str> {
    match c {
        '&' => Some("&amp;"),
        '<' => Some("&lt;"),
        '>' => Some("&gt;"),
        _ => None,
    }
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

/// The reason, every line of it in a quote, in a room of `room` bytes.
fn quote(text: &str, room: usize) -> Bounded {
    let mut quoted = Bounded::new(room);
    if text.trim().is_empty() {
        quoted.push("_(no reason given)_");
        return quoted;
    }
    let text = text.replace("\r\n", "\n");
    for (number, line) in text
        .trim_end_matches(is_line_break)
        .split(is_line_break)
        .enumerate()
    {
        quoted.push(if number == 0 { "> " } else { "\n> " });
        for c in line.chars() {
            quoted.push_char(if c.is_control() { ' ' } else { c });
        }
    }
    quoted
}

/// Text written piece by piece into a room of so many bytes. A piece is taken whole or not
/// at all, and from the first that has no room nothing more is taken: an ellipsis stands
/// where the text ends then. So a text is never cut inside a character, an entity, or the
/// mark that starts a quoted line.
struct Bounded {
    text: String,
    room: usize,
    /// Where the text is cut when the next piece has no room: the last place between two
    /// pieces that leaves the ellipsis its room.
    mark: usize,
    /// How long the text is with every piece taken.
    len: usize,
}

impl Bounded {
    fn new(room: usize) -> Self {
        debug_assert!(room >= ELLIPSIS.len());
        Self {
            text: String::new(),
            room,
            mark: 0,
            len: 0,
        }
    }

    /// Whether a piece had no room.
    fn is_cut(&self) -> bool {
        self.len > self.room
    }

    fn push(&mut self, piece: &str) {
        let cut = self.is_cut();
        self.len += piece.len();
        if cut {
            return;
        }
        if self.text.len() + ELLIPSIS.len() <= self.room {
            self.mark = self.text.len();
        }
        if self.is_cut() {
            self.text.truncate(self.mark);
            self.text.push_str(ELLIPSIS);
        } else {
            self.text.push_str(piece);
        }
    }

    /// Takes `c` as text that stands for itself, the way [`escape`] writes it.
    fn push_char(&mut self, c: char) {
        match entity(c) {
            Some(entity) => self.push(entity),
            None => self.push(c.encode_utf8(&mut [0; 4])),
        }
    }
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

    /// A request that asks for domains, each on a line of the length given. The domains are
    /// numbered, so that every line is told from the others.
    fn asking(lines: &[usize]) -> PermissionRequest {
        let mut request = request(RequestState::Pending);
        request.items = lines
            .iter()
            .enumerate()
            .map(|(number, line)| {
                // The bullet, the word and the code span around the name take 13 bytes.
                let name = format!("{number:03}.");
                RequestedItem::Permission(Permission::Domain(format!(
                    "{name}{}",
                    "a".repeat(line - 13 - name.len())
                )))
            })
            .collect();
        request
    }

    /// The sections that say what is asked for: the ones before the reason's.
    fn asks(message: &Message) -> Vec<String> {
        let mut sections: Vec<String> = message
            .blocks
            .iter()
            .filter(|block| block["type"] == "section")
            .filter_map(|block| block["text"]["text"].as_str())
            .map(str::to_owned)
            .collect();
        let reason = sections.pop().expect("a section for the reason");
        assert!(reason.starts_with("*Reason*\n"), "{reason}");
        sections
    }

    fn lengths(sections: &[String]) -> Vec<usize> {
        sections.iter().map(String::len).collect()
    }

    /// The text of every context block: what is said of a request that is not shown whole,
    /// and how a decided one ended.
    fn contexts(message: &Message) -> Vec<String> {
        message
            .blocks
            .iter()
            .filter(|block| block["type"] == "context")
            .map(|block| block["elements"][0]["text"].as_str().unwrap().to_owned())
            .collect()
    }

    fn button_ids(message: &Message) -> Vec<String> {
        buttons(message).into_iter().map(|(id, _, _)| id).collect()
    }

    /// Slack's limits as its documentation gives them, held to in bytes, and the room this
    /// module keeps for the texts of a whole message.
    fn assert_slack_takes(message: &Message) {
        let within = |text: &Value, most: usize| {
            let text = text.as_str().unwrap_or_else(|| panic!("no text: {text}"));
            assert!(
                (1..=most).contains(&text.len()),
                "{} bytes where at most {most} are taken: {text}",
                text.len()
            );
            text.len()
        };
        assert!(
            message.blocks.len() <= 50,
            "{} blocks",
            message.blocks.len()
        );
        within(&Value::from(message.text.clone()), 4000);
        let mut total = 0;
        for block in &message.blocks {
            match block["type"].as_str().unwrap() {
                "header" => total += within(&block["text"]["text"], 150),
                "section" => match block["fields"].as_array() {
                    Some(fields) => {
                        assert!(fields.len() <= 10);
                        for field in fields {
                            total += within(&field["text"], 2000);
                        }
                    }
                    None => total += within(&block["text"]["text"], 3000),
                },
                "context" => {
                    let elements = block["elements"].as_array().unwrap();
                    assert!(elements.len() <= 10);
                    for element in elements {
                        total += within(&element["text"], 3000);
                    }
                }
                "actions" => {
                    let elements = block["elements"].as_array().unwrap();
                    assert!((1..=25).contains(&elements.len()));
                    for element in elements {
                        total += within(&element["text"]["text"], 75);
                        within(&element["value"], 2000);
                        within(&element["action_id"], 255);
                    }
                }
                other => panic!("a block of type {other}"),
            }
        }
        assert!(total < 12_000, "{total} bytes of text in all");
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

    /// A request from `dev` declaring `temporary-pulumi`, sent to api.pulumi.com, with the
    /// host beside it.
    fn declaring(state: RequestState) -> PermissionRequest {
        let mut request = request(state);
        request.items = vec![
            RequestedItem::Permission(Permission::Domain("api.pulumi.com".into())),
            RequestedItem::TemporarySecret {
                name: "temporary-pulumi".into(),
                readable: false,
                inject: vec![mondenkind_api::Injection {
                    domain: "api.pulumi.com".into(),
                    header: "Authorization".into(),
                    format: Some("token {value}".into()),
                }],
            },
        ];
        request.requested_for = Some("2h".parse().unwrap());
        request
    }

    #[test]
    fn a_declared_secret_is_given_on_the_approver_s_device_and_not_approved_here() {
        let message = render(&declaring(RequestState::Pending));
        // Denied here, and approved nowhere here.
        assert_eq!(
            buttons(&message),
            vec![("deny".into(), r#"{"request":"r1"}"#.into(), "Deny…".into())]
        );
        let notice = contexts(&message);
        assert_eq!(notice.len(), 1, "{notice:?}");
        assert!(
            notice[0].contains("`mondenkind user secret fill r1`")
                && notice[0].contains("not given here"),
            "{}",
            notice[0]
        );
        // Where the value goes is there to be seen.
        let asks = section(&message, "*Asks for*");
        assert!(
            asks.contains(
                "• temporary secret `temporary-pulumi`, its value from you: \u{26a0}\u{fe0f} *sent to `api.pulumi.com`* in `Authorization` as `token {value}`"
            ),
            "{asks}"
        );
        assert!(asks.contains("• domain `api.pulumi.com`"), "{asks}");
        let mut readable = declaring(RequestState::Pending);
        readable.items[1] = RequestedItem::TemporarySecret {
            name: "temporary-db".into(),
            readable: true,
            inject: Vec::new(),
        };
        let asks = section(&render(&readable), "*Asks for*");
        assert!(
            asks.contains(
                "`temporary-db`, its value from you: \u{26a0}\u{fe0f} *read by the environment*"
            ),
            "{asks}"
        );
        assert_slack_takes(&message);
        // Decided, it says how it ended, as any other; given back, by whom.
        let at: Timestamp = "2026-11-06T10:30:00Z".parse().unwrap();
        let released = render(&declaring(RequestState::Released { at }));
        assert!(released.blocks.iter().all(|b| b["type"] != "actions"));
        assert_eq!(released.text, "Permission request r1 from dev: released");
        let outcome = contexts(&released);
        assert!(
            outcome[0].starts_with("\u{21a9}\u{fe0f} Given back by the environment on <!date^"),
            "{outcome:?}"
        );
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
            // Any request the environment gives back, a temporary secret or none.
            (
                RequestState::Released { at },
                "released",
                "Given back by the environment on <!date^1793959500^",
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
                RequestedItem::TemporarySecret {
                    name: hostile.into(),
                    readable: true,
                    inject: vec![mondenkind_api::Injection {
                        domain: hostile.into(),
                        header: hostile.into(),
                        format: Some(hostile.into()),
                    }],
                },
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
            RequestState::Released { at },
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

    #[test]
    fn what_is_asked_for_goes_into_two_sections_a_line_at_a_time() {
        // One section while it holds every line: the label's 10 bytes, and 29 lines of 100
        // with the line break before each.
        let request = asking(&[100; 29]);
        let sections = asks(&render(&request));
        assert_eq!(lengths(&sections), [10 + 29 * 101]);
        assert_eq!(fits(&request), Ok(()));

        // The line that has no room there starts the second section, whole. Nothing else
        // changes for the approver.
        let request = asking(&[100; 30]);
        let message = render(&request);
        let sections = asks(&message);
        assert_eq!(sections.len(), 2);
        assert_eq!(sections[0].len(), 10 + 29 * 101);
        assert_eq!(sections[1], format!("• domain `029.{}`", "a".repeat(83)));
        assert_eq!(fits(&request), Ok(()));
        assert_eq!(button_ids(&message), ["approve", "approve_with", "deny"]);
        assert_eq!(contexts(&message), Vec::<String>::new());

        // A section is filled to its last byte, and not past it.
        let mut lines = vec![100; 28];
        lines.push(161);
        assert_eq!(lengths(&asks(&render(&asking(&lines)))), [3000]);
        lines[28] = 162;
        assert_eq!(
            lengths(&asks(&render(&asking(&lines)))),
            [10 + 28 * 101, 162]
        );

        // Two sections hold 58 such lines: 29 after the label, and 29 without one. Every
        // item is there once, on a line of its own, in the order asked.
        let request = asking(&[100; 58]);
        let message = render(&request);
        let sections = asks(&message);
        assert_eq!(lengths(&sections), [10 + 29 * 101, 29 * 101 - 1]);
        let lines: Vec<&str> = sections
            .iter()
            .flat_map(|section| section.lines())
            .collect();
        assert_eq!(lines.len(), 1 + 58);
        assert_eq!(lines[0], "*Asks for*");
        for (number, line) in lines[1..].iter().enumerate() {
            assert_eq!(*line, format!("• domain `{number:03}.{}`", "a".repeat(83)));
        }
        assert_eq!(fits(&request), Ok(()));
        assert_eq!(button_ids(&message), ["approve", "approve_with", "deny"]);
        assert_slack_takes(&message);

        // One item may take a section by itself; the label stands alone before it then.
        let request = asking(&[3000]);
        assert_eq!(lengths(&asks(&render(&request))), [10, 3000]);
        assert_eq!(fits(&request), Ok(()));
    }

    #[test]
    fn a_request_with_no_room_is_not_shown_whole_and_cannot_be_approved() {
        // One line more than two sections hold.
        let request = asking(&[100; 59]);
        assert_eq!(
            fits(&request).unwrap_err().to_string(),
            "only the first 58 of 59 items fit in the message an approver is shown; ask for \
             the others in a request of their own"
        );
        let message = render(&request);
        let sections = asks(&message);
        assert_eq!(lengths(&sections), [10 + 29 * 101, 29 * 101 - 1]);
        assert!(all_text(&message).contains("`057."));
        assert!(!all_text(&message).contains("`058."));
        assert_eq!(
            contexts(&message),
            [
                "\u{26a0}\u{fe0f} This request is longer than a message holds. Not shown here: 1 \
                 of 59 items asked for. It cannot be approved here. Its id is `r1`."
            ]
        );
        assert_eq!(button_ids(&message), ["deny"]);
        assert_slack_takes(&message);

        // An item longer than a section has no room wherever it stands, and what comes
        // after it is not shown either: the list ends where it is no longer whole.
        let request = asking(&[100, 3001, 100]);
        assert_eq!(
            fits(&request).unwrap_err().to_string(),
            "item 2 takes 3001 bytes as an approver is shown it, and at most 3000 fit"
        );
        let message = render(&request);
        assert_eq!(
            asks(&message),
            [format!("*Asks for*\n• domain `000.{}`", "a".repeat(83))]
        );
        assert!(
            contexts(&message)[0].contains("Not shown here: 2 of 3 items asked for."),
            "{:?}",
            contexts(&message)
        );
        assert_eq!(button_ids(&message), ["deny"]);
        assert_slack_takes(&message);

        // The first one already: nothing stands under the label then, and that is said.
        let request = asking(&[3001]);
        assert_eq!(
            fits(&request).unwrap_err().to_string(),
            "item 1 takes 3001 bytes as an approver is shown it, and at most 3000 fit"
        );
        let message = render(&request);
        assert_eq!(asks(&message), ["*Asks for*\n_(not shown)_"]);
        assert!(
            contexts(&message)[0].contains("Not shown here: 1 of 1 items asked for."),
            "{:?}",
            contexts(&message)
        );
        assert_eq!(button_ids(&message), ["deny"]);
        assert_slack_takes(&message);

        // An item that fills a section is not too long by itself: two of them are, since
        // the first section has the label in it.
        assert_eq!(
            fits(&asking(&[3000, 3000])).unwrap_err().to_string(),
            "only the first 1 of 2 items fit in the message an approver is shown; ask for \
             the others in a request of their own"
        );

        // The reason has one section: the label, and 2991 bytes of the reason as it is
        // quoted.
        let mut request = self::request(RequestState::Pending);
        request.reason = "a".repeat(2989);
        assert_eq!(fits(&request), Ok(()));
        let message = render(&request);
        assert_eq!(
            section(&message, "*Reason*"),
            format!("*Reason*\n> {}", "a".repeat(2989))
        );
        assert_eq!(button_ids(&message), ["approve", "approve_with", "deny"]);
        assert_eq!(contexts(&message), Vec::<String>::new());
        assert_slack_takes(&message);

        // A byte more: the ellipsis has its room within the section.
        request.reason.push('a');
        assert_eq!(
            fits(&request).unwrap_err().to_string(),
            "the reason takes 2992 bytes as an approver is shown it, and at most 2991 fit"
        );
        let message = render(&request);
        assert_eq!(
            section(&message, "*Reason*"),
            format!("*Reason*\n> {}\u{2026}", "a".repeat(2986))
        );
        assert_eq!(
            contexts(&message),
            [
                "\u{26a0}\u{fe0f} This request is longer than a message holds. Not shown here: \
                 part of the reason. It cannot be approved here. Its id is `r1`."
            ]
        );
        assert_eq!(button_ids(&message), ["deny"]);
        assert_slack_takes(&message);

        // Both at once are said at once, to whoever asked and to whoever reads.
        let mut request = asking(&[100; 59]);
        request.reason = "a".repeat(5000);
        assert_eq!(
            fits(&request).unwrap_err().to_string(),
            "only the first 58 of 59 items fit in the message an approver is shown; ask for \
             the others in a request of their own; the reason takes 5002 bytes as an approver \
             is shown it, and at most 2991 fit"
        );
        assert_eq!(
            contexts(&render(&request)),
            [
                "\u{26a0}\u{fe0f} This request is longer than a message holds. Not shown here: 1 \
                 of 59 items asked for, part of the reason. It cannot be approved here. Its id \
                 is `r1`."
            ]
        );

        // A request decided before is updated all the same. Its message says what is not
        // shown and how it ended, and there is nothing left to approve. The id is a value
        // like any other.
        let at: Timestamp = "2026-11-06T10:05:00Z".parse().unwrap();
        request.id = "<!channel>".into();
        for state in [
            RequestState::Approved {
                by: "alice".into(),
                at,
                expires_at: None,
            },
            RequestState::Denied {
                by: "alice".into(),
                at,
                denial_reason: None,
            },
            RequestState::Expired,
            RequestState::Revoked {
                by: "alice".into(),
                at,
            },
        ] {
            request.state = state;
            assert!(fits(&request).is_err());
            let message = render(&request);
            let contexts = contexts(&message);
            assert_eq!(contexts.len(), 2, "{contexts:?}");
            assert_eq!(
                contexts[0],
                "\u{26a0}\u{fe0f} This request is longer than a message holds. Not shown here: 1 \
                 of 59 items asked for, part of the reason. Its id is `&lt;!channel&gt;`."
            );
            assert!(
                !message
                    .blocks
                    .iter()
                    .any(|block| block["type"] == "actions"),
                "{contexts:?}"
            );
            assert_eq!(message.blocks.last().unwrap()["type"], "context");
            assert_slack_takes(&message);
        }
    }

    #[test]
    fn a_reason_is_cut_between_characters_entities_and_lines() {
        let cut = |reason: String| {
            let mut request = request(RequestState::Pending);
            request.reason = reason;
            assert!(fits(&request).is_err());
            let message = render(&request);
            assert_slack_takes(&message);
            section(&message, "*Reason*")
        };
        // Three bytes a character: 996 of them fit beside the mark of the quote. Of 997, as
        // many are shown as leave the ellipsis its room.
        let mut whole = request(RequestState::Pending);
        whole.reason = "あ".repeat(996);
        assert_eq!(fits(&whole), Ok(()));
        assert_eq!(
            cut("あ".repeat(997)),
            format!("*Reason*\n> {}\u{2026}", "あ".repeat(995))
        );
        // Four bytes a character.
        assert_eq!(
            cut("\u{1f642}".repeat(1000)),
            format!("*Reason*\n> {}\u{2026}", "\u{1f642}".repeat(746))
        );
        // An entity is there whole or not at all.
        assert_eq!(
            cut("&".repeat(1000)),
            format!("*Reason*\n> {}\u{2026}", "&amp;".repeat(597))
        );
        // Every line shown is a quoted one, and the text ends in one.
        assert_eq!(
            cut("line\n".repeat(1000)),
            format!("*Reason*\n{}\u{2026}", vec!["> line"; 427].join("\n"))
        );
        // The mark that starts a quoted line is whole or not there: 2988 bytes of the first
        // line leave the ellipsis its room and the second line none.
        assert_eq!(
            cut(format!("{}\nsecond", "a".repeat(2986))),
            format!("*Reason*\n> {}\u{2026}", "a".repeat(2986))
        );
        // Megabytes are no different.
        let text = cut("理由 & <more>\n".repeat(100_000));
        assert!(text.len() <= 3000, "{}", text.len());
        assert!(text.ends_with('\u{2026}'), "{text}");
        assert!(
            text.lines().skip(1).all(|line| line.starts_with("> ")),
            "{text}"
        );
    }

    #[test]
    fn a_long_denial_reason_ends_in_an_ellipsis() {
        let outcome = |reason: String| {
            let message = render(&request(RequestState::Denied {
                by: "alice".into(),
                at: "2026-11-06T10:05:00Z".parse().unwrap(),
                denial_reason: Some(reason),
            }));
            assert_slack_takes(&message);
            contexts(&message).pop().unwrap()
        };
        // Fifteen hundred bytes are shown as they are.
        let whole = "a".repeat(1500);
        assert!(outcome(whole.clone()).ends_with(&format!(">: {whole}")));
        assert_eq!(denial_reason_too_long(&whole), None);
        // A byte more, and the ellipsis has its room among them.
        let long = "a".repeat(1501);
        assert!(outcome(long.clone()).ends_with(&format!(">: {}\u{2026}", "a".repeat(1497))));
        assert_eq!(denial_reason_too_long(&long), Some(1501));
        // An entity is whole here too, and so is a character of several bytes.
        assert!(outcome("<".repeat(500)).ends_with(&format!(">: {}\u{2026}", "&lt;".repeat(374))));
        assert_eq!(denial_reason_too_long(&"<".repeat(500)), Some(2000));
        assert!(outcome("却".repeat(600)).ends_with(&format!(">: {}\u{2026}", "却".repeat(499))));
        assert_eq!(denial_reason_too_long(&"却".repeat(600)), Some(1800));
    }

    #[test]
    fn what_the_denial_modal_takes_as_a_reason_is_shown_whole() {
        // As many characters as the modal takes, of the kinds that are longest as they are
        // shown: the three written as entities, and characters of one to four bytes.
        for c in [
            '&',
            '<',
            '>',
            'a',
            '\n',
            'é',
            '却',
            '\u{1f642}',
            '\u{10ffff}',
        ] {
            let reason = c.to_string().repeat(REASON_MAX_CHARS);
            assert_eq!(denial_reason_too_long(&reason), None, "{c:?}");
            let message = render(&request(RequestState::Denied {
                by: "alice".into(),
                at: "2026-11-06T10:05:00Z".parse().unwrap(),
                denial_reason: Some(reason.clone()),
            }));
            assert_slack_takes(&message);
            let outcome = contexts(&message).pop().unwrap();
            assert!(
                outcome.ends_with(&format!(">: {}", escape(&reason))),
                "{c:?}"
            );
        }
        // The room is no more than that: one `&` more has none.
        assert_eq!(
            denial_reason_too_long(&"&".repeat(REASON_MAX_CHARS + 1)),
            Some(5 * (REASON_MAX_CHARS + 1))
        );
    }

    #[test]
    fn a_time_too_long_for_the_button_is_not_named_on_it() {
        let shown = |time: &str| {
            let mut request = request(RequestState::Pending);
            request.requested_for = Some(time.parse().unwrap());
            request.max_duration = None;
            let message = render(&request);
            assert_slack_takes(&message);
            message
        };
        // Thirty bytes of a label are shown, twelve of them before the time.
        assert_eq!(buttons(&shown("8766000h"))[0].2, "Approve for 8766000h");
        assert_eq!(
            buttons(&shown("100h 59m 59s 999ms"))[0].2,
            "Approve for 100h 59m 59s 999ms"
        );
        // A byte more would not be shown. The button then says what it does without the
        // time and approves for the same time, which is read in full above it.
        let message = shown("1000h 59m 59s 999ms");
        assert_eq!(
            buttons(&message)[0],
            (
                "approve".to_owned(),
                r#"{"request":"r1","expires_in":"PT1000H59M59.999S"}"#.to_owned(),
                "Approve as requested".to_owned()
            )
        );
        assert!(
            all_text(&message).contains("*Requested for*\\n1000h 59m 59s 999ms"),
            "{}",
            all_text(&message)
        );
    }

    #[test]
    fn a_message_at_its_fullest_is_what_slack_takes() {
        let name = "n".repeat(64);
        let at = Timestamp::MAX;
        let states = || {
            [
                RequestState::Pending,
                RequestState::Approved {
                    by: name.clone(),
                    at,
                    expires_at: Some(at),
                },
                RequestState::Denied {
                    by: name.clone(),
                    at,
                    denial_reason: Some("&".repeat(5000)),
                },
                RequestState::Expired,
                RequestState::Revoked {
                    by: name.clone(),
                    at,
                },
            ]
        };
        // Every name as long as an identifier may be, times with every unit at its most,
        // and the three sections full to the last byte.
        let longest: Span = "175307616h 59m 59s 999ms 999us 999ns".parse().unwrap();
        let full = |state: RequestState| {
            let mut request = asking(&[2989, 3000]);
            request.id = name.clone();
            request.environment = name.clone();
            request.reason = "a".repeat(2989);
            request.requested_for = Some(longest);
            request.max_duration = Some(longest);
            request.requested_at = at;
            request.state = state;
            request
        };
        for state in states() {
            let request = full(state);
            assert_eq!(fits(&request), Ok(()));
            let message = render(&request);
            assert_eq!(lengths(&asks(&message)), [3000, 3000]);
            assert_eq!(section(&message, "*Reason*").len(), 3000);
            // Nothing is said to be left out: the one context there is says how a decided
            // request ended.
            let decided = !matches!(request.state, RequestState::Pending);
            assert_eq!(contexts(&message).len(), usize::from(decided));
            assert_slack_takes(&message);
        }
        // A request that declares a secret has no button that approves, and says what to
        // run instead: with that, and what is left out, it is still what Slack takes.
        let mut declaring = full(RequestState::Pending);
        declaring.items.push(RequestedItem::TemporarySecret {
            name: name.clone(),
            readable: true,
            inject: Vec::new(),
        });
        let message = render(&declaring);
        assert_eq!(contexts(&message).len(), 2);
        assert_eq!(button_ids(&message), ["deny"]);
        assert_slack_takes(&message);
        // Past it in every part at once: a thousand items more than have room and a reason
        // of megabytes, or a single item of a megabyte.
        let mut lines = vec![2989, 3000];
        lines.extend([100; 1000]);
        for (lines, sections) in [
            (lines.as_slice(), [3000, 3000].as_slice()),
            ([1_000_000].as_slice(), [24].as_slice()),
        ] {
            for state in states() {
                let mut request = full(state);
                request.items = asking(lines).items;
                request.reason = "理由 & <more>\n".repeat(100_000);
                assert!(fits(&request).is_err());
                let message = render(&request);
                assert_eq!(lengths(&asks(&message)), sections);
                assert_slack_takes(&message);
            }
        }
    }
}
