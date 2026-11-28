//! Where a request was posted, in the one string ProxyBox keeps of it.
//!
//! A [`MessageRef`] is kept in the store's `channel_posts` and handed back after a restart, so
//! everything an edit or the end of a request needs is in it: the room, the post's event, and
//! the reactions the bot put under it, which are taken back once the request is decided. It
//! also carries what deciding needs to know of the post: the time the request asks, which
//! approving with ✅ is for, and whether the post shows the request whole, without which it
//! cannot be approved here. Like a Slack button's value, the message knows what it approves,
//! and a request never changes what it asks.

use jiff::Span;
use matrix_sdk::ruma::{OwnedEventId, OwnedRoomId};
use mondenkind_approval::MessageRef;
use serde::{Deserialize, Serialize};

/// A post of a request, and the bot's reactions under it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Post {
    pub room: OwnedRoomId,
    pub event: OwnedEventId,
    /// The bot's ✅, when it put one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approve: Option<OwnedEventId>,
    /// The bot's ❌, when it put one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deny: Option<OwnedEventId>,
    /// The time the request asks, which ✅ approves it for; none for no expiry.
    #[serde(default, rename = "for", skip_serializing_if = "Option::is_none")]
    pub requested_for: Option<Span>,
    /// Whether the post leaves part of the request out, as one taken before the limit on
    /// length may: then it cannot be approved here.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub partial: bool,
}

/// Spans are compared field by field: a post is the same post when it says the same.
impl PartialEq for Post {
    fn eq(&self, other: &Self) -> bool {
        self.room == other.room
            && self.event == other.event
            && self.approve == other.approve
            && self.deny == other.deny
            && self.requested_for.map(Span::fieldwise) == other.requested_for.map(Span::fieldwise)
            && self.partial == other.partial
    }
}

impl Eq for Post {}

impl Post {
    pub fn to_ref(&self) -> MessageRef {
        MessageRef::new(serde_json::to_string(self).expect("a post serializes"))
    }

    pub fn from_ref(message: &MessageRef) -> Result<Self, serde_json::Error> {
        serde_json::from_str(message.as_str())
    }

    /// The bot's reactions under the post.
    pub fn reactions(&self) -> impl Iterator<Item = &OwnedEventId> {
        self.approve.iter().chain(&self.deny)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_post_round_trips_through_its_reference() {
        let post = Post {
            room: "!abc:example.org".try_into().unwrap(),
            event: "$post".try_into().unwrap(),
            approve: Some("$yes".try_into().unwrap()),
            deny: Some("$no".try_into().unwrap()),
            requested_for: Some("2h".parse().unwrap()),
            partial: false,
        };
        let message = post.to_ref();
        assert_eq!(
            message.as_str(),
            r#"{"room":"!abc:example.org","event":"$post","approve":"$yes","deny":"$no","for":"PT2H"}"#
        );
        assert_eq!(Post::from_ref(&message).unwrap(), post);
        assert_eq!(post.reactions().count(), 2);

        let bare = Post {
            approve: None,
            deny: None,
            requested_for: None,
            ..post.clone()
        };
        let message = bare.to_ref();
        assert_eq!(
            message.as_str(),
            r#"{"room":"!abc:example.org","event":"$post"}"#
        );
        assert_eq!(Post::from_ref(&message).unwrap(), bare);

        let partial = Post {
            approve: None,
            partial: true,
            ..post
        };
        let message = partial.to_ref();
        assert_eq!(
            message.as_str(),
            r#"{"room":"!abc:example.org","event":"$post","deny":"$no","for":"PT2H","partial":true}"#
        );
        assert_eq!(Post::from_ref(&message).unwrap(), partial);
        assert!(Post::from_ref(&MessageRef::new("C0123:1.100")).is_err());
    }
}
