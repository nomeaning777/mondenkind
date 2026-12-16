//! How a permission request looks in Matrix.
//!
//! One function renders a request in any state, so the message posted when the request arrives
//! and every edit after it come from the same place. A message carries its text twice: plain
//! (`body`, also what notifications show) and as HTML (`formatted_body`). Pending requests say
//! how to decide them, with reactions and replies; decided ones say how they ended instead.
//!
//! Most of what a request says is written by the environment that asks: the reason, and what
//! it asks for (a regular expression, a path, a tool's name). None of it is markup here. Every
//! piece is HTML-escaped, values are put in code spans in printable ASCII (anything else
//! written the way Rust writes it, `\u{202e}`), and the reason is quoted line by line, so it
//! cannot pose as a line of the message. The message's `m.mentions` is empty, which keeps the
//! push rules that look for names and `@room` in the text from firing on it: nothing a request
//! says notifies anyone.
//!
//! A message has room for only so much: a Matrix event takes 65,536 bytes at most, everything
//! counted, and an edit carries the text twice, encrypted. So the bytes of the text are counted
//! as they are sent (JSON-escaped), in both forms, and the two together are held to
//! [`CONTENT_LIMIT`]. Everything but what is asked for and the reason has a room of its own
//! that it never outgrows ([`FIXED`]); what is asked for and the reason share the rest.
//! [`fits`] says whether a request has that room. [`render`] does not fail for one that has
//! not, as a store may keep one from before: it shows what has room and says what is left out,
//! and offers no way to approve then, since nobody is to approve what they were not shown.
//!
//! A request that declares a temporary secret is approved by giving the secret's value, on the
//! approver's own device, and never in Matrix. Its message offers no way to approve; it says
//! what to run instead, and where the value would go, for the approver to look at before they
//! give it.

use std::fmt;

use jiff::{Span, SpanRelativeTo, Timestamp};
use matrix_sdk::ruma::events::Mentions;
use matrix_sdk::ruma::events::room::message::RoomMessageEventContent;
use mondenkind_api::{Permission, PermissionRequest, RequestState, RequestedItem};

/// The reaction that approves a request for the time it asks.
pub const APPROVE: &str = "\u{2705}";
/// The reaction that denies a request, without a reason.
pub const DENY: &str = "\u{274c}";

/// The most the text of a message may take, plain and HTML together, in bytes as JSON carries
/// them. Measured (`size_tests`): an edit of a message this long, encrypted, has a content of
/// 59,620 bytes, which leaves room under the 65,536 a homeserver takes for what the server
/// adds to it (582 bytes as Synapse made one). The edit is the longest event: it carries the
/// text twice, and encryption writes it in base64, a third longer.
pub const CONTENT_LIMIT: usize = 22_000;
/// The room of everything in a message but what is asked for and the reason: the header, the
/// fields, how to decide or how it ended, and the notices. A test holds its longest to it.
pub(crate) const FIXED: usize = 6_000;
/// The room what is asked for and the reason share.
pub const ROOM: usize = CONTENT_LIMIT - FIXED;
/// The room of a denial's reason in the line that says how a request ended, plain and HTML
/// together. A reason given in a reply has room here: it is 300 characters at most, and a
/// character takes 9 bytes at most in both forms together, as an `"` does (`\"` and
/// `&quot;`).
pub(crate) const DENIAL_REASON: usize = 3_000;
const _: () = assert!(crate::reply::REASON_MAX_CHARS * 9 <= DENIAL_REASON);
/// Stands where a text ends before its end.
const ELLIPSIS: &str = "\u{2026}";

/// A message's text, plain and as HTML.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub body: String,
    pub html: String,
}

impl Message {
    /// The content of an `m.room.message` that shows the text, and mentions nobody.
    pub fn content(&self) -> RoomMessageEventContent {
        // An explicit empty `m.mentions` disables the legacy push rules, so a display name or
        // "@room" in a request does not notify anyone.
        RoomMessageEventContent::text_html(&self.body, &self.html).add_mentions(Mentions::new())
    }

    /// The bytes the text takes as it is sent, both forms together.
    pub fn size(&self) -> usize {
        json_len(&self.body) + json_len(&self.html)
    }
}

/// Renders `request` as it currently stands.
pub fn render(request: &PermissionRequest) -> Message {
    let layout = Layout::of(request);
    let mut text = Text::default();
    text.raw("", "<p><b>")
        .text(&format!("Permission request from {}", request.environment))
        .raw("\n", "</b></p>\n<p>");
    field(&mut text, "Environment", |text| {
        text.code(&request.environment);
    });
    text.raw("\n", "<br>");
    field(&mut text, "Requested", |text| {
        text.text(&date(request.requested_at));
    });
    text.raw("\n", "<br>");
    field(&mut text, "Requested for", |text| {
        text.text(&match request.requested_for {
            Some(span) => duration(span),
            None => "no expiry".to_owned(),
        });
    });
    text.raw("\n", "<br>");
    field(&mut text, "Longest allowed", |text| {
        text.text(&match request.max_duration {
            Some(span) => duration(span),
            None => "no limit".to_owned(),
        });
    });
    text.raw("\n", "</p>\n<p><b>Asks for:</b></p>\n<ul>");
    text.raw("Asks for:\n", "");
    for item in &layout.items {
        text.raw("• ", "<li>").append(item).raw("\n", "</li>");
    }
    if layout.items.is_empty() && !request.items.is_empty() {
        text.raw("• (not shown)\n", "<li><i>(not shown)</i></li>");
    }
    text.raw("Reason:\n", "</ul>\n<p><b>Reason:</b></p>\n<blockquote>")
        .append(&layout.reason)
        .raw("\n", "</blockquote>\n");
    if let Some(left_out) = &layout.left_out {
        text.raw("", "<p>")
            .text(&left_out.notice(request))
            .raw("\n", "</p>\n");
    }
    text.raw("", "<p>");
    match &request.state {
        RequestState::Pending if declares_secret(request) => {
            fill_notice(&mut text, request);
            text.raw("\n", "<br>");
            deny_only(&mut text);
        }
        RequestState::Pending if layout.left_out.is_some() => deny_only(&mut text),
        RequestState::Pending => how_to_decide(&mut text, request),
        state => {
            outcome(&mut text, state);
        }
    }
    text.raw("", "</p>");
    Message {
        body: text.plain,
        html: text.html,
    }
}

/// Whether `request` has room in a message: everything it asks for, and its reason to the end.
/// It is laid out as [`render`] lays it out, so that what is said here holds for what is
/// posted, whatever the request's state.
pub fn fits(request: &PermissionRequest) -> Result<(), TooLong> {
    match Layout::of(request).left_out {
        None => Ok(()),
        Some(left_out) => Err(left_out.too_long),
    }
}

/// What a request takes beyond its room. It reads as an answer to whoever asked: how long the
/// request is, by the measure it is held to, which of its parts is the longer, and what to do
/// about it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TooLong {
    /// What the items take, all of them.
    asks: usize,
    /// What the reason takes, all of it.
    reason: usize,
}

impl fmt::Display for TooLong {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "it takes {} bytes as an approver is shown it, and at most {ROOM} fit; ",
            self.asks + self.reason
        )?;
        if self.asks >= self.reason {
            write!(
                f,
                "what it asks for takes {} of them: ask for part of it in a request of its own",
                self.asks
            )
        } else {
            write!(f, "the reason takes {} of them: shorten it", self.reason)
        }
    }
}

impl std::error::Error for TooLong {}

/// What of a request is not shown.
#[derive(Clone, Debug, PartialEq, Eq)]
struct LeftOut {
    too_long: TooLong,
    /// How many items are shown, and how many the request has, when not all are shown.
    items: Option<(usize, usize)>,
    /// Whether the reason is cut.
    reason: bool,
}

impl LeftOut {
    /// What an approver reads under a request that is not shown whole.
    fn notice(&self, request: &PermissionRequest) -> String {
        let mut parts = Vec::new();
        if let Some((shown, asked)) = self.items {
            parts.push(format!("{} of {asked} items asked for", asked - shown));
        }
        if self.reason {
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
            request.id
        )
    }
}

/// What a request says in the words of whoever asks, in the room a message has for it.
struct Layout {
    /// The items shown: the first ones, as many as have room.
    items: Vec<Text>,
    /// The reason, quoted, as much of it as has room.
    reason: Text,
    left_out: Option<LeftOut>,
}

impl Layout {
    fn of(request: &PermissionRequest) -> Self {
        let lines: Vec<Text> = request.items.iter().map(item).collect();
        let costs: Vec<usize> = lines.iter().map(item_cost).collect();
        let asks: usize = costs.iter().sum();
        let reason = quote(&request.reason, usize::MAX);
        if asks + reason.full <= ROOM {
            return Self {
                items: lines,
                reason: reason.text,
                left_out: None,
            };
        }
        // Each part gets what it needs of half the room, and the other the rest.
        let half = ROOM / 2;
        let items_room = if asks <= half {
            asks
        } else if reason.full <= half {
            ROOM - reason.full
        } else {
            half
        };
        let mut shown = 0;
        let mut taken = 0;
        for cost in &costs {
            if taken + cost > items_room {
                break;
            }
            taken += cost;
            shown += 1;
        }
        let quoted = quote(&request.reason, ROOM - taken);
        let left_out = LeftOut {
            too_long: TooLong {
                asks,
                reason: reason.full,
            },
            items: (shown < lines.len()).then_some((shown, lines.len())),
            reason: quoted.is_cut(),
        };
        Self {
            items: lines.into_iter().take(shown).collect(),
            reason: quoted.text,
            left_out: Some(left_out),
        }
    }
}

/// What an item takes in the message, the marks of its line included.
fn item_cost(line: &Text) -> usize {
    let mut text = Text::default();
    text.raw("• ", "<li>").append(line).raw("\n", "</li>");
    text.cost()
}

/// A field of the request: `Label: value`.
fn field(text: &mut Text, label: &str, value: impl FnOnce(&mut Text)) {
    text.raw(&format!("{label}: "), &format!("<b>{label}:</b> "));
    value(text);
}

/// How to decide a pending request that is shown whole.
fn how_to_decide(text: &mut Text, request: &PermissionRequest) {
    if as_requested_is_allowed(request) {
        text.text(&format!(
            "React {APPROVE} to approve {}, {DENY} to deny.",
            match request.requested_for {
                Some(span) => format!("for {}", duration(span)),
                None => "without expiry".to_owned(),
            }
        ));
    } else {
        text.text(&format!("React {DENY} to deny."));
    }
    text.raw("\n", "<br>").text(&format!(
        "Reply \"approve 1h\" to approve with another expiry{}, \"deny <reason>\" to deny \
         with a reason.",
        match request.max_duration {
            None => ", \"approve forever\" without one",
            Some(_) => "",
        }
    ));
}

/// How to decide a pending request that cannot be approved here.
fn deny_only(text: &mut Text) {
    text.text(&format!(
        "React {DENY} to deny, or reply \"deny <reason>\" to deny with a reason."
    ));
}

/// Whether `request` declares a temporary secret: then giving its value approves it, which is
/// not done in Matrix.
fn declares_secret(request: &PermissionRequest) -> bool {
    request
        .items
        .iter()
        .any(|item| matches!(item, RequestedItem::TemporarySecret { .. }))
}

/// What an approver of a request that declares a temporary secret does instead of reacting.
fn fill_notice(text: &mut Text, request: &PermissionRequest) {
    text.text(
        "\u{1f511} Giving the secret's value is what approves this request, and it is not \
         given here. On your own device: ",
    )
    .code(&format!("mondenkind user secret fill {}", request.id))
    .text(
        ". It shows where the value goes before it reads the value; give a token that does \
         no more than this needs, and is short-lived.",
    );
}

/// Whether approving for exactly `requested_for` can succeed under `max_duration`.
pub(crate) fn as_requested_is_allowed(request: &PermissionRequest) -> bool {
    match (request.requested_for, request.max_duration) {
        (_, None) => true,
        (None, Some(_)) => false,
        (Some(requested), Some(max)) => requested
            .compare((max, SpanRelativeTo::days_are_24_hours()))
            .is_ok_and(|order| order.is_le()),
    }
}

/// Whether a reaction that approves goes with the post of `request`: the request is pending,
/// shown whole, approved by a reaction, and the policy can accept approving it for the time it
/// asks.
pub(crate) fn offers_approve(request: &PermissionRequest) -> bool {
    matches!(request.state, RequestState::Pending)
        && !declares_secret(request)
        && fits(request).is_ok()
        && as_requested_is_allowed(request)
}

/// How a request ended. The emoji are the characters themselves.
fn outcome(text: &mut Text, state: &RequestState) {
    match state {
        RequestState::Pending => unreachable!("pending requests say how to decide them"),
        RequestState::Approved { by, at, expires_at } => {
            text.text(&format!(
                "\u{2705} Approved by {by} on {}, {}",
                date(*at),
                match expires_at {
                    Some(expires_at) => format!("expires {}", date(*expires_at)),
                    None => "never expires".to_owned(),
                }
            ));
        }
        RequestState::Denied {
            by,
            at,
            denial_reason,
        } => {
            text.text(&format!("\u{26d4} Denied by {by} on {}", date(*at)));
            if let Some(reason) = denial_reason {
                text.text(": ").append(&denial(reason).text);
            }
        }
        RequestState::Expired => {
            text.text("\u{231b} Expired without a decision");
        }
        RequestState::Revoked { by, at } => {
            text.text(&format!(
                "\u{21a9}\u{fe0f} Revoked by {by} on {}",
                date(*at)
            ));
        }
        RequestState::Released { at } => {
            text.text(&format!(
                "\u{21a9}\u{fe0f} Given back by the environment on {}",
                date(*at)
            ));
        }
    }
}

/// The reason given for denying a request, on one line, in the room it has.
fn denial(reason: &str) -> Bounded {
    let mut shown = Bounded::new(DENIAL_REASON);
    for c in reason.chars() {
        let c = if c.is_control() || is_line_break(c) {
            ' '
        } else {
            c
        };
        shown.push_char(c);
    }
    shown
}

fn item(item: &RequestedItem) -> Text {
    let mut text = Text::default();
    match item {
        RequestedItem::Set(id) => {
            text.text("permission set ").code(id);
        }
        RequestedItem::Permission(Permission::Domain(matcher)) => {
            text.text("domain ").code(matcher);
        }
        RequestedItem::Permission(Permission::Http {
            domain,
            methods,
            paths,
        }) => {
            text.text("http ").code(domain);
            if let Some(methods) = methods {
                text.text(" ").code(&methods.join(","));
            }
            if let Some(paths) = paths {
                text.text(" ").codes(paths);
            }
        }
        RequestedItem::Permission(Permission::Secret { name, scope }) => {
            text.text("secret ").code(name);
            if !scope.is_empty() {
                text.text(" {");
                for (n, (key, value)) in scope.iter().enumerate() {
                    if n > 0 {
                        text.text(", ");
                    }
                    text.code(&format!("{key}={value}"));
                }
                text.text("}");
            }
        }
        RequestedItem::Permission(Permission::Mcp { server, tools }) => {
            text.text("mcp ").code(server);
            match tools {
                Some(tools) => {
                    text.text(" ").codes(tools);
                }
                None => {
                    text.text(" (every tool)");
                }
            }
        }
        RequestedItem::Permission(Permission::Tcp { domain, ports }) => {
            text.text("tcp ").code(domain).text(" ports ").codes(ports);
        }
        RequestedItem::Permission(Permission::Gcp { role }) => {
            text.text("gcp role ").code(role);
        }
        RequestedItem::Permission(Permission::GcpHost { domain }) => {
            text.text("gcp host ")
                .code(domain)
                .text(" (credentials pinned)");
        }
        RequestedItem::Permission(Permission::Jwt { audience }) => {
            text.text("jwt for ")
                .code(audience)
                .text(" (a token saying who the environment is)");
        }
        RequestedItem::Permission(Permission::Environment {
            owner,
            environment,
            ports,
        }) => {
            match environment {
                Some(environment) => text.text("environment ").code(environment).text(" of "),
                None => text.text("every environment of "),
            };
            text.code(owner).text(" ports ").codes(ports);
        }
        RequestedItem::Permission(Permission::Warpgate { role }) => {
            text.text("warpgate role ").code(role);
        }
        RequestedItem::Permission(Permission::Egress { name }) => {
            text.text("egress ").code(name);
        }
        RequestedItem::Permission(Permission::Cloudsql { instance }) => {
            text.text("cloudsql ")
                .code(instance)
                .text(" (connections through its connectors)");
        }
        // Where the value goes is what the approver is to look at: the environment chose it.
        RequestedItem::TemporarySecret {
            name,
            readable,
            inject,
        } => {
            text.text("temporary secret ")
                .code(name)
                .text(", its value from you: ");
            let mut first = true;
            for target in inject {
                if !first {
                    text.text("; ");
                }
                first = false;
                text.text("\u{26a0}\u{fe0f} ")
                    .bold("sent to")
                    .text(" ")
                    .code(&target.domain)
                    .text(" in ")
                    .code(&target.header);
                if let Some(format) = &target.format {
                    text.text(" as ").code(format);
                }
            }
            if *readable {
                if !first {
                    text.text("; ");
                }
                text.text("\u{26a0}\u{fe0f} ")
                    .bold("read by the environment");
            }
        }
    }
    text
}

/// A timestamp, in UTC: Matrix has no way to show one in the reader's time zone.
fn date(at: Timestamp) -> String {
    at.strftime("%Y-%m-%d %H:%M UTC").to_string()
}

/// A span in the friendly form, as in `1h 30m`.
fn duration(span: Span) -> String {
    format!("{span:#}")
}

/// Text that stands for itself in HTML.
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

fn entity(c: char) -> Option<&'static str> {
    match c {
        '&' => Some("&amp;"),
        '<' => Some("&lt;"),
        '>' => Some("&gt;"),
        '"' => Some("&quot;"),
        '\'' => Some("&#39;"),
        _ => None,
    }
}

/// How many bytes `text` takes in a JSON string, as serde_json writes it: `"` and `\` are
/// escaped, and so are control characters, as `\n` and the like or `\u00XX`.
pub(crate) fn json_len(text: &str) -> usize {
    text.chars()
        .map(|c| match c {
            '"' | '\\' | '\u{8}' | '\u{c}' | '\n' | '\r' | '\t' => 2,
            '\0'..='\u{1f}' => 6,
            c => c.len_utf8(),
        })
        .sum()
}

/// Whatever ends a line somewhere: a reason is quoted line by line, and none of its lines may
/// stand outside the quote.
fn is_line_break(c: char) -> bool {
    matches!(
        c,
        '\n' | '\r' | '\u{b}' | '\u{c}' | '\u{85}' | '\u{2028}' | '\u{2029}'
    )
}

/// The reason, every line of it in a quote, in a room of `room` bytes.
fn quote(reason: &str, room: usize) -> Bounded {
    let mut quoted = Bounded::new(room);
    if reason.trim().is_empty() {
        quoted.push("> (no reason given)", "<i>(no reason given)</i>");
        return quoted;
    }
    let reason = reason.replace("\r\n", "\n");
    for (number, line) in reason
        .trim_end_matches(is_line_break)
        .split(is_line_break)
        .enumerate()
    {
        if number == 0 {
            quoted.push("> ", "");
        } else {
            quoted.push("\n> ", "<br>");
        }
        for c in line.chars() {
            quoted.push_char(if c.is_control() { ' ' } else { c });
        }
    }
    quoted
}

/// Text written twice, plain and as HTML: what is written as text is the same in both, and
/// escaped in the HTML.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Text {
    plain: String,
    html: String,
}

impl Text {
    /// The bytes it takes as it is sent, both forms together.
    fn cost(&self) -> usize {
        json_len(&self.plain) + json_len(&self.html)
    }

    /// Writes each form as it is given: what is fixed here, and nothing a request says.
    fn raw(&mut self, plain: &str, html: &str) -> &mut Self {
        self.plain.push_str(plain);
        self.html.push_str(html);
        self
    }

    fn text(&mut self, text: &str) -> &mut Self {
        self.plain.push_str(text);
        self.html.push_str(&escape(text));
        self
    }

    fn bold(&mut self, text: &str) -> &mut Self {
        self.plain.push_str(text);
        self.html.push_str("<b>");
        self.html.push_str(&escape(text));
        self.html.push_str("</b>");
        self
    }

    fn append(&mut self, other: &Text) -> &mut Self {
        self.plain.push_str(&other.plain);
        self.html.push_str(&other.html);
        self
    }

    /// A value in a code span, on one line: a name, a regular expression, a path. It is shown
    /// in printable ASCII, and anything else is written the way Rust writes it (`\n`,
    /// `\u{202e}`). So is a backtick (`\u{60}`), which ends a code span in the plain text.
    /// Nothing in a value ends its span or its line, turns the text that follows around, or is
    /// there without being seen, and what an approver reads is what is asked.
    fn code(&mut self, value: &str) -> &mut Self {
        let mut shown = String::with_capacity(value.len());
        for c in value.chars() {
            match c {
                '`' => shown.extend(c.escape_unicode()),
                ' '..='~' => shown.push(c),
                c => shown.extend(c.escape_default()),
            }
        }
        self.plain.push('`');
        self.plain.push_str(&shown);
        self.plain.push('`');
        self.html.push_str("<code>");
        self.html.push_str(&escape(&shown));
        self.html.push_str("</code>");
        self
    }

    /// Each value in a code span of its own.
    fn codes(&mut self, values: &[String]) -> &mut Self {
        for (n, value) in values.iter().enumerate() {
            if n > 0 {
                self.text(", ");
            }
            self.code(value);
        }
        self
    }
}

/// Text written piece by piece into a room of so many bytes, both forms together. A piece is
/// taken whole or not at all, and from the first that has no room nothing more is taken: an
/// ellipsis stands where the text ends then. So a text is never cut inside a character, an
/// entity, or the mark that starts a quoted line.
struct Bounded {
    text: Text,
    room: usize,
    /// Where the text is cut when the next piece has no room: the last place between two
    /// pieces that leaves the ellipsis its room, in each form.
    mark: (usize, usize),
    /// What the text takes with every piece taken.
    full: usize,
}

impl Bounded {
    fn new(room: usize) -> Self {
        Self {
            text: Text::default(),
            room,
            mark: (0, 0),
            full: 0,
        }
    }

    /// Whether a piece had no room.
    fn is_cut(&self) -> bool {
        self.full > self.room
    }

    fn push(&mut self, plain: &str, html: &str) {
        let cut = self.is_cut();
        let taken = self.full;
        self.full = self.full.saturating_add(json_len(plain) + json_len(html));
        if cut {
            return;
        }
        if taken + 2 * ELLIPSIS.len() <= self.room {
            self.mark = (self.text.plain.len(), self.text.html.len());
        }
        if self.is_cut() {
            self.text.plain.truncate(self.mark.0);
            self.text.html.truncate(self.mark.1);
            self.text.raw(ELLIPSIS, ELLIPSIS);
        } else {
            self.text.raw(plain, html);
        }
    }

    /// Takes `c` as text that stands for itself.
    fn push_char(&mut self, c: char) {
        let plain = c.encode_utf8(&mut [0; 4]).to_owned();
        match entity(c) {
            Some(entity) => self.push(&plain, entity),
            None => self.push(&plain, &plain),
        }
    }
}

#[cfg(test)]
mod tests {
    use mondenkind_api::Injection;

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

    /// A request asking for `count` items, each a domain whose line takes about `len` bytes.
    fn asking(count: usize, len: usize, reason: &str) -> PermissionRequest {
        let mut request = request(RequestState::Pending);
        request.items = (0..count)
            .map(|n| {
                let name = format!("{n:04}.{}", "a".repeat(len.saturating_sub(5)));
                RequestedItem::Permission(Permission::Domain(name))
            })
            .collect();
        request.reason = reason.to_owned();
        request
    }

    #[test]
    fn a_pending_request_says_how_to_decide_it() {
        let message = render(&request(RequestState::Pending));
        assert_eq!(
            message.body,
            "Permission request from dev\n\
             Environment: `dev`\n\
             Requested: 2026-11-06 10:00 UTC\n\
             Requested for: 1h 30m\n\
             Longest allowed: 2h\n\
             Asks for:\n\
             • permission set `prod`\n\
             • domain `*.npmjs.org`\n\
             Reason:\n\
             > deploy\n\
             > second line\n\
             React ✅ to approve for 1h 30m, ❌ to deny.\n\
             Reply \"approve 1h\" to approve with another expiry, \"deny <reason>\" to deny with a reason."
        );
        assert_eq!(
            message.html,
            "<p><b>Permission request from dev</b></p>\n\
             <p><b>Environment:</b> <code>dev</code><br>\
             <b>Requested:</b> 2026-11-06 10:00 UTC<br>\
             <b>Requested for:</b> 1h 30m<br>\
             <b>Longest allowed:</b> 2h</p>\n\
             <p><b>Asks for:</b></p>\n\
             <ul><li>permission set <code>prod</code></li><li>domain <code>*.npmjs.org</code></li></ul>\n\
             <p><b>Reason:</b></p>\n\
             <blockquote>deploy<br>second line</blockquote>\n\
             <p>React ✅ to approve for 1h 30m, ❌ to deny.<br>\
             Reply &quot;approve 1h&quot; to approve with another expiry, &quot;deny &lt;reason&gt;&quot; to deny with a reason.</p>"
        );
        assert!(offers_approve(&request(RequestState::Pending)));
    }

    #[test]
    fn the_content_mentions_nobody_and_carries_both_forms() {
        let content =
            serde_json::to_value(render(&request(RequestState::Pending)).content()).unwrap();
        assert_eq!(content["m.mentions"], serde_json::json!({}));
        assert_eq!(content["msgtype"], "m.text");
        assert_eq!(content["format"], "org.matrix.custom.html");
        assert!(
            content["body"]
                .as_str()
                .unwrap()
                .starts_with("Permission request")
        );
    }

    #[test]
    fn approving_as_requested_is_offered_only_when_it_can_succeed() {
        // Longer than allowed: only denying is offered by reaction, and another expiry
        // by reply.
        let mut long = request(RequestState::Pending);
        long.requested_for = Some("3h".parse().unwrap());
        let message = render(&long);
        assert!(
            message
                .body
                .contains("React ❌ to deny.\nReply \"approve 1h\"")
        );
        assert!(!message.body.contains("React ✅"));
        assert!(!offers_approve(&long));

        // Without expiry, where the policy has no limit: so it says, and "forever" is offered.
        let mut forever = request(RequestState::Pending);
        forever.requested_for = None;
        forever.max_duration = None;
        let message = render(&forever);
        assert!(
            message
                .body
                .contains("React ✅ to approve without expiry, ❌ to deny.\nReply \"approve 1h\" to approve with another expiry, \"approve forever\" without one,"),
            "{}",
            message.body
        );
        assert!(offers_approve(&forever));

        // Without expiry, where the policy has a limit: no reaction approves.
        let mut unlimited = request(RequestState::Pending);
        unlimited.requested_for = None;
        assert!(!offers_approve(&unlimited));
        assert!(render(&unlimited).body.contains("React ❌ to deny.\n"));
    }

    #[test]
    fn decided_requests_show_how_they_ended() {
        let at: Timestamp = "2026-11-06T10:05:00Z".parse().unwrap();
        let cases = [
            (
                RequestState::Approved {
                    by: "alice".into(),
                    at,
                    expires_at: Some("2026-11-06T11:35:00Z".parse().unwrap()),
                },
                "✅ Approved by alice on 2026-11-06 10:05 UTC, expires 2026-11-06 11:35 UTC",
            ),
            (
                RequestState::Approved {
                    by: "alice".into(),
                    at,
                    expires_at: None,
                },
                "✅ Approved by alice on 2026-11-06 10:05 UTC, never expires",
            ),
            (
                RequestState::Denied {
                    by: "bob".into(),
                    at,
                    denial_reason: Some("not <now>\nlater".into()),
                },
                "⛔ Denied by bob on 2026-11-06 10:05 UTC: not <now> later",
            ),
            (RequestState::Expired, "⌛ Expired without a decision"),
            (
                RequestState::Revoked {
                    by: "alice".into(),
                    at,
                },
                "↩\u{fe0f} Revoked by alice on 2026-11-06 10:05 UTC",
            ),
            (
                RequestState::Released { at },
                "↩\u{fe0f} Given back by the environment on 2026-11-06 10:05 UTC",
            ),
        ];
        for (state, line) in cases {
            let request = request(state);
            let message = render(&request);
            assert!(message.body.ends_with(line), "{}", message.body);
            assert!(!message.body.contains("React"), "{}", message.body);
            assert!(!offers_approve(&request));
        }
        let denied = render(&request(RequestState::Denied {
            by: "bob".into(),
            at,
            denial_reason: Some("not <now>".into()),
        }));
        assert!(
            denied
                .html
                .ends_with("<p>⛔ Denied by bob on 2026-11-06 10:05 UTC: not &lt;now&gt;</p>"),
            "{}",
            denied.html
        );
    }

    #[test]
    fn a_long_denial_reason_is_cut_where_it_is_shown() {
        let request = request(RequestState::Denied {
            by: "bob".into(),
            at: Timestamp::UNIX_EPOCH,
            denial_reason: Some("&".repeat(2000)),
        });
        let message = render(&request);
        assert!(message.body.ends_with(ELLIPSIS));
        assert!(message.html.ends_with(&format!("{ELLIPSIS}</p>")));
        assert!(message.size() <= FIXED + ROOM);
    }

    #[test]
    fn an_empty_reason_is_marked() {
        let mut request = request(RequestState::Pending);
        request.reason = " \n ".into();
        let message = render(&request);
        assert!(message.body.contains("Reason:\n> (no reason given)\n"));
        assert!(
            message
                .html
                .contains("<blockquote><i>(no reason given)</i></blockquote>")
        );
    }

    #[test]
    fn nothing_a_request_carries_is_markup_or_poses_as_the_message() {
        let mut request = request(RequestState::Pending);
        request.environment = "dev".into();
        request.reason =
            "<a href=\"https://evil.example\">ok</a> @room\nReact ✅ to approve\r\n\u{0}x".into();
        request.items = vec![
            RequestedItem::Permission(Permission::Domain("<b>x</b>`\u{202e}".into())),
            RequestedItem::Permission(Permission::Http {
                domain: "api.example.com".into(),
                methods: Some(vec!["GET".into()]),
                paths: Some(vec!["/a\nb".into()]),
            }),
        ];
        let message = render(&request);
        // The quote holds every line of the reason, and a value is one line of ASCII.
        assert!(
            message.body.contains(
                "> <a href=\"https://evil.example\">ok</a> @room\n> React ✅ to approve\n>  x\n"
            ),
            "{}",
            message.body
        );
        assert!(
            message
                .body
                .contains("• domain `<b>x</b>\\u{60}\\u{202e}`\n"),
            "{}",
            message.body
        );
        assert!(
            message
                .body
                .contains("• http `api.example.com` `GET` `/a\\nb`\n")
        );
        // In HTML nothing of it is a tag, an entity of its own, or an attribute.
        assert!(
            message.html.contains(
                "<blockquote>&lt;a href=&quot;https://evil.example&quot;&gt;ok&lt;/a&gt; @room<br>React ✅ to approve<br> x</blockquote>"
            ),
            "{}",
            message.html
        );
        assert!(
            message
                .html
                .contains("<li>domain <code>&lt;b&gt;x&lt;/b&gt;\\u{60}\\u{202e}</code></li>"),
            "{}",
            message.html
        );
        assert!(!message.html.contains("<a "));
        assert!(!message.html.contains("<b>x"));
    }

    #[test]
    fn a_declared_secret_is_given_on_the_approvers_device_and_not_approved_here() {
        let mut request = request(RequestState::Pending);
        request.items = vec![
            RequestedItem::Permission(Permission::Domain("api.example.com".into())),
            RequestedItem::TemporarySecret {
                name: "temporary-token".into(),
                readable: true,
                inject: vec![Injection {
                    domain: "api.example.com".into(),
                    header: "Authorization".into(),
                    format: Some("Bearer {value}".into()),
                }],
            },
        ];
        let message = render(&request);
        assert!(
            message.body.contains(
                "• temporary secret `temporary-token`, its value from you: ⚠\u{fe0f} sent to `api.example.com` in `Authorization` as `Bearer {value}`; ⚠\u{fe0f} read by the environment\n"
            ),
            "{}",
            message.body
        );
        assert!(
            message
                .html
                .contains("<b>sent to</b> <code>api.example.com</code>")
        );
        assert!(message.html.contains("<b>read by the environment</b>"));
        assert!(
            message
                .body
                .contains("On your own device: `mondenkind user secret fill r1`.")
        );
        assert!(
            message
                .body
                .ends_with("React ❌ to deny, or reply \"deny <reason>\" to deny with a reason.")
        );
        assert!(!offers_approve(&request));
    }

    #[test]
    fn every_kind_of_item_reads_as_it_is_asked() {
        let mut request = request(RequestState::Pending);
        request.items = vec![
            RequestedItem::Permission(Permission::Secret {
                name: "user:alice/gh".into(),
                scope: [("repositories".to_owned(), "a/b".to_owned())].into(),
            }),
            RequestedItem::Permission(Permission::Mcp {
                server: "notes".into(),
                tools: None,
            }),
            RequestedItem::Permission(Permission::Mcp {
                server: "notes".into(),
                tools: Some(vec!["read".into(), "list".into()]),
            }),
            RequestedItem::Permission(Permission::Tcp {
                domain: "db.example.com".into(),
                ports: vec!["5432".into()],
            }),
            RequestedItem::Permission(Permission::Gcp {
                role: "roles/viewer".into(),
            }),
            RequestedItem::Permission(Permission::GcpHost {
                domain: "*.googleapis.com".into(),
            }),
            RequestedItem::Permission(Permission::Jwt {
                audience: "notes".into(),
            }),
            RequestedItem::Permission(Permission::Environment {
                owner: "user:bob".into(),
                environment: Some("notes".into()),
                ports: vec!["8080".into(), "9000-9010".into()],
            }),
            RequestedItem::Permission(Permission::Environment {
                owner: "group:research".into(),
                environment: None,
                ports: vec!["9900".into()],
            }),
            RequestedItem::Permission(Permission::Warpgate { role: "ops".into() }),
        ];
        let body = render(&request).body;
        for line in [
            "• secret `user:alice/gh` {`repositories=a/b`}",
            "• mcp `notes` (every tool)",
            "• mcp `notes` `read`, `list`",
            "• tcp `db.example.com` ports `5432`",
            "• gcp role `roles/viewer`",
            "• gcp host `*.googleapis.com` (credentials pinned)",
            "• jwt for `notes` (a token saying who the environment is)",
            "• environment `notes` of `user:bob` ports `8080`, `9000-9010`",
            "• every environment of `group:research` ports `9900`",
            "• warpgate role `ops`",
        ] {
            assert!(body.contains(&format!("{line}\n")), "{line}: {body}");
        }
    }

    #[test]
    fn json_lengths_are_what_serde_writes() {
        for text in ["plain", "\"\\\n\t\u{1}\u{7f}", "日本語 ✅", "\u{2028}"] {
            assert_eq!(
                json_len(text),
                serde_json::to_string(text).unwrap().len() - 2,
                "{text:?}"
            );
        }
    }

    #[test]
    fn a_request_that_fills_its_room_fits_and_one_byte_more_does_not() {
        // The reason alone, of ASCII: each byte is counted in both forms, and the quote
        // takes "> " in plain text.
        let reason = |len: usize| {
            let mut request = request(RequestState::Pending);
            request.items = Vec::new();
            request.reason = "x".repeat(len);
            request
        };
        assert_eq!(Layout::of(&reason(1)).reason.cost(), 2 + 2);
        let most = (ROOM - 2) / 2;
        assert!(fits(&reason(most)).is_ok());
        let error = fits(&reason(most + 1)).unwrap_err();
        let takes = 2 + 2 * (most + 1);
        assert_eq!(
            error.to_string(),
            format!(
                "it takes {takes} bytes as an approver is shown it, and at most {ROOM} fit; the reason takes {takes} of them: shorten it"
            )
        );
    }

    #[test]
    fn a_request_too_long_says_which_part_is_longer() {
        let error = fits(&asking(400, 100, "short")).unwrap_err();
        assert!(
            error
                .to_string()
                .ends_with("ask for part of it in a request of its own"),
            "{error}"
        );
        let error = fits(&asking(1, 10, &"x".repeat(ROOM))).unwrap_err();
        assert!(error.to_string().ends_with("shorten it"), "{error}");
    }

    #[test]
    fn a_request_taken_before_the_limit_shows_what_has_room_and_cannot_be_approved() {
        // Many items and a long reason: each part gets half the room.
        let request = asking(400, 100, &"y".repeat(ROOM));
        let message = render(&request);
        assert!(message.size() <= CONTENT_LIMIT, "{}", message.size());
        let shown = message.body.matches("\n• domain").count();
        assert!(shown > 10 && shown < 400, "{shown}");
        assert!(
            message.body.contains(&format!(
                "Not shown here: {} of 400 items asked for, part of the reason. It cannot be approved here. Its id is r1."
            , 400 - shown)),
            "{}",
            message.body
        );
        assert!(message.body.contains(&format!("y{ELLIPSIS}\n")));
        assert!(
            message
                .body
                .ends_with("React ❌ to deny, or reply \"deny <reason>\" to deny with a reason.")
        );
        assert!(!offers_approve(&request));

        // A short reason is shown whole, and the items take the rest.
        let request = asking(400, 100, "short");
        let message = render(&request);
        assert!(message.body.contains("> short\n"));
        assert!(message.body.contains("Not shown here: "));
        assert!(!message.body.contains("part of the reason"));
        assert!(message.size() <= CONTENT_LIMIT);

        // Once decided, it says nothing about approving.
        let mut decided = asking(400, 100, "short");
        decided.state = RequestState::Expired;
        let message = render(&decided);
        assert!(!message.body.contains("cannot be approved"));
        assert!(message.body.ends_with("⌛ Expired without a decision"));

        // An item longer than the room is not shown, and nothing after it.
        let request = asking(2, ROOM, "short");
        let message = render(&request);
        assert!(message.body.contains("Asks for:\n• (not shown)\n"));
        assert!(
            message
                .body
                .contains("Not shown here: 2 of 2 items asked for.")
        );
    }

    #[test]
    fn whatever_is_not_asked_for_or_the_reason_stays_within_its_room() {
        // Everything at its longest: names of 64 bytes, spans of every unit, a denial
        // reason over its room, the notices of a request not shown whole and of a secret.
        let name = "n".repeat(64);
        let span: Span = "19y 11mo 3w 6d 23h 59m 59s 999ms 999us 999ns"
            .parse()
            .unwrap();
        let worst = |state: RequestState, secret: bool| {
            let mut request = PermissionRequest {
                id: name.clone(),
                environment: name.clone(),
                owner: Some(format!("group:{name}")),
                items: Vec::new(),
                reason: String::new(),
                requested_for: Some(span),
                requested_at: Timestamp::MAX,
                max_duration: Some(span),
                state,
            };
            if secret {
                request.items.push(RequestedItem::TemporarySecret {
                    name: "s".repeat(10_000),
                    readable: true,
                    inject: Vec::new(),
                });
            }
            request
        };
        let at = Timestamp::MAX;
        let states = [
            RequestState::Pending,
            RequestState::Approved {
                by: name.clone(),
                at,
                expires_at: Some(at),
            },
            RequestState::Denied {
                by: name.clone(),
                at,
                denial_reason: Some("\"".repeat(10_000)),
            },
            RequestState::Revoked {
                by: name.clone(),
                at,
            },
            RequestState::Released { at },
            RequestState::Expired,
        ];
        for state in states {
            for secret in [false, true] {
                let request = worst(state.clone(), secret);
                let layout = Layout::of(&request);
                let variable =
                    layout.items.iter().map(item_cost).sum::<usize>() + layout.reason.cost();
                let fixed = render(&request).size() - variable;
                assert!(fixed <= FIXED, "{fixed} for {state:?}");
            }
        }
    }

    #[test]
    fn what_fits_is_rendered_within_the_limit() {
        // Items and the reason sharing the room up to its last byte.
        for (count, len) in [(1, 10), (30, 200), (100, 50)] {
            let mut request = asking(count, len, "");
            let used = Layout::of(&request)
                .items
                .iter()
                .map(item_cost)
                .sum::<usize>();
            request.reason = "z".repeat((ROOM - used - 2) / 2);
            fits(&request).unwrap();
            let message = render(&request);
            assert!(message.size() <= CONTENT_LIMIT, "{}", message.size());
        }
    }
}
