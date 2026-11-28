//! What approvers write and react with, read as decisions.
//!
//! Matrix has no buttons and no dialogs. A request is decided by a reaction to its post (✅
//! approves for the time asked, ❌ denies) or by a reply to it that starts with a command:
//!
//! - `approve`: for the time asked;
//! - `approve 1h 30m`: for that long, written as the Slack dialog takes it;
//! - `approve forever`: without expiry, where the policy allows;
//! - `deny`, or `deny <reason>`: with a reason of 300 characters at most.
//!
//! The command is the reply's first word, in any case. A reply that starts with anything else
//! is conversation and is left alone.

use jiff::Span;

use crate::render::{APPROVE, DENY};

/// The most characters a reason for a denial may have, as the Slack dialog takes it.
pub const REASON_MAX_CHARS: usize = 300;

/// What a reaction asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reaction {
    Approve,
    Deny,
}

impl Reaction {
    /// The reaction a key stands for, with or without a variation selector: clients add one,
    /// or not, to ask for the emoji's picture rather than its text.
    pub fn of(key: &str) -> Option<Self> {
        let bare: String = key
            .chars()
            .filter(|c| !matches!(c, '\u{fe0e}' | '\u{fe0f}'))
            .collect();
        if bare == APPROVE {
            Some(Self::Approve)
        } else if bare == DENY {
            Some(Self::Deny)
        } else {
            None
        }
    }
}

/// How long an approval by reply is for.
#[derive(Clone, Debug)]
pub enum Expiry {
    /// The time the request asks.
    AsRequested,
    /// No expiry.
    Never,
    For(Span),
}

/// Spans are compared field by field: `90m` is not `1h 30m`, as it is not written so.
impl PartialEq for Expiry {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::AsRequested, Self::AsRequested) | (Self::Never, Self::Never) => true,
            (Self::For(a), Self::For(b)) => a.fieldwise() == b.fieldwise(),
            _ => false,
        }
    }
}

impl Eq for Expiry {}

/// A command a reply gives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    Approve(Expiry),
    Deny(Option<String>),
}

/// What a reply says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
    /// Not a command: conversation.
    Conversation,
    Command(Command),
    /// A command written wrong, with what to tell whoever wrote it.
    Invalid(String),
}

/// Reads the text of a reply. The quote of the message replied to, which some clients still
/// put before the reply's own text, is not part of it.
pub fn parse(body: &str) -> Reply {
    let text = without_fallback(body).trim();
    let (word, rest) = match text.split_once(char::is_whitespace) {
        Some((word, rest)) => (word, rest.trim()),
        None => (text, ""),
    };
    if word.eq_ignore_ascii_case("approve") {
        if rest.is_empty() {
            Reply::Command(Command::Approve(Expiry::AsRequested))
        } else if rest.eq_ignore_ascii_case("forever") {
            Reply::Command(Command::Approve(Expiry::Never))
        } else {
            match rest.parse::<Span>() {
                Ok(span) => Reply::Command(Command::Approve(Expiry::For(span))),
                Err(_) => Reply::Invalid(
                    "Not a duration. Reply \"approve 1h 30m\" or \"approve 2d\", \"approve\" for \
                     the time asked, or \"approve forever\" for no expiry."
                        .to_owned(),
                ),
            }
        }
    } else if word.eq_ignore_ascii_case("deny") {
        let chars = rest.chars().count();
        if rest.is_empty() {
            Reply::Command(Command::Deny(None))
        } else if chars > REASON_MAX_CHARS {
            Reply::Invalid(format!(
                "The reason is {chars} characters long, and at most {REASON_MAX_CHARS} are taken."
            ))
        } else {
            Reply::Command(Command::Deny(Some(rest.to_owned())))
        }
    } else {
        Reply::Conversation
    }
}

/// `body` without a reply fallback: the lines that start with `>` at its beginning, and the
/// empty line after them.
fn without_fallback(body: &str) -> &str {
    if !body.starts_with('>') {
        return body;
    }
    let mut rest = body;
    while rest.starts_with('>') {
        rest = match rest.split_once('\n') {
            Some((_, after)) => after,
            None => "",
        };
    }
    rest.strip_prefix('\n').unwrap_or(rest)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn command(body: &str) -> Command {
        match parse(body) {
            Reply::Command(command) => command,
            other => panic!("{body:?}: {other:?}"),
        }
    }

    #[test]
    fn approve_takes_the_time_asked_another_time_or_none() {
        assert_eq!(command("approve"), Command::Approve(Expiry::AsRequested));
        assert_eq!(
            command("  Approve \n"),
            Command::Approve(Expiry::AsRequested)
        );
        assert_eq!(command("APPROVE forever"), Command::Approve(Expiry::Never));
        assert_eq!(command("approve Forever"), Command::Approve(Expiry::Never));
        assert_eq!(
            command("approve 1h 30m"),
            Command::Approve(Expiry::For("1h 30m".parse().unwrap()))
        );
        assert_eq!(
            command("approve 2d"),
            Command::Approve(Expiry::For("2d".parse().unwrap()))
        );
        assert!(matches!(parse("approve soon"), Reply::Invalid(_)));
        assert!(matches!(parse("approve 1h please"), Reply::Invalid(_)));
    }

    #[test]
    fn deny_takes_an_optional_reason_of_300_characters() {
        assert_eq!(command("deny"), Command::Deny(None));
        assert_eq!(command("Deny   "), Command::Deny(None));
        assert_eq!(
            command("deny not now\nmaybe tomorrow"),
            Command::Deny(Some("not now\nmaybe tomorrow".into()))
        );
        let longest = "理".repeat(REASON_MAX_CHARS);
        assert_eq!(
            command(&format!("deny {longest}")),
            Command::Deny(Some(longest.clone()))
        );
        assert_eq!(
            parse(&format!("deny {longest}x")),
            Reply::Invalid("The reason is 301 characters long, and at most 300 are taken.".into())
        );
    }

    #[test]
    fn anything_else_is_conversation() {
        for body in [
            "",
            "approved",
            "denied",
            "why do you need this?",
            "I approve",
            "✅",
        ] {
            assert_eq!(parse(body), Reply::Conversation, "{body:?}");
        }
    }

    #[test]
    fn the_quote_of_a_reply_fallback_is_not_read() {
        assert_eq!(
            command("> <@bot:example.org> Permission request from dev\n> React ✅\n\ndeny no"),
            Command::Deny(Some("no".into()))
        );
        assert_eq!(parse("> only a quote"), Reply::Conversation);
        // A command that is quoted is not one.
        assert_eq!(parse("> approve\n\nok"), Reply::Conversation);
    }

    #[test]
    fn reactions_are_read_with_or_without_a_variation_selector() {
        assert_eq!(Reaction::of("✅"), Some(Reaction::Approve));
        assert_eq!(Reaction::of("✅\u{fe0f}"), Some(Reaction::Approve));
        assert_eq!(Reaction::of("❌"), Some(Reaction::Deny));
        assert_eq!(Reaction::of("❌\u{fe0f}"), Some(Reaction::Deny));
        assert_eq!(Reaction::of("❌\u{fe0e}"), Some(Reaction::Deny));
        for other in ["👍", "✔\u{fe0f}", "✅✅", "", "x"] {
            assert_eq!(Reaction::of(other), None, "{other:?}");
        }
    }
}
