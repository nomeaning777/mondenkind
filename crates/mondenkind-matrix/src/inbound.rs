//! What comes in from a room that the channel may act on: reactions, and replies to an event.
//!
//! The SDK gives a room's events decrypted, or as they were sent when they could not be
//! decrypted. [`read`] keeps what could decide a request and leaves out everything else, which
//! is most of a room's timeline: conversation, state, edits. Whether the event it relates to is
//! one of the channel's posts is the channel's to say.

use matrix_sdk::ruma::events::room::encrypted;
use matrix_sdk::ruma::events::room::message::{MessageType, Relation};
use matrix_sdk::ruma::events::{
    AnySyncMessageLikeEvent, AnySyncTimelineEvent, SyncMessageLikeEvent,
};
use matrix_sdk::ruma::serde::Raw;
use matrix_sdk::ruma::{EventId, OwnedEventId, OwnedUserId};

/// An event of a room that relates to another one, as a decision would.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Inbound {
    /// A reaction `key` to `target`.
    Reaction {
        sender: OwnedUserId,
        event: OwnedEventId,
        target: OwnedEventId,
        key: String,
    },
    /// A text that replies to `target`, or is written in its thread.
    Reply {
        sender: OwnedUserId,
        event: OwnedEventId,
        target: OwnedEventId,
        in_thread: bool,
        body: String,
    },
    /// A reply to `target`, or a message in its thread, that could not be decrypted. What it
    /// relates to is not encrypted; what it says is not known.
    Undecryptable {
        sender: OwnedUserId,
        event: OwnedEventId,
        target: OwnedEventId,
        in_thread: bool,
    },
}

impl Inbound {
    /// The event itself.
    pub fn event(&self) -> &EventId {
        match self {
            Inbound::Reaction { event, .. }
            | Inbound::Reply { event, .. }
            | Inbound::Undecryptable { event, .. } => event,
        }
    }
}

/// Reads an event of a room's timeline: `None` for what cannot decide a request. A reply is
/// read only when it is text (`m.text`): the body of a file is its name.
pub fn read(raw: &Raw<AnySyncTimelineEvent>) -> Option<Inbound> {
    let AnySyncTimelineEvent::MessageLike(event) = raw.deserialize().ok()? else {
        return None;
    };
    match event {
        AnySyncMessageLikeEvent::Reaction(SyncMessageLikeEvent::Original(event)) => {
            Some(Inbound::Reaction {
                sender: event.sender,
                event: event.event_id,
                target: event.content.relates_to.event_id,
                key: event.content.relates_to.key,
            })
        }
        AnySyncMessageLikeEvent::RoomMessage(SyncMessageLikeEvent::Original(event)) => {
            let MessageType::Text(text) = event.content.msgtype else {
                return None;
            };
            let (target, in_thread) = match event.content.relates_to? {
                Relation::Reply(reply) => (reply.in_reply_to.event_id, false),
                Relation::Thread(thread) => (thread.event_id, true),
                _ => return None,
            };
            Some(Inbound::Reply {
                sender: event.sender,
                event: event.event_id,
                target,
                in_thread,
                body: text.body,
            })
        }
        AnySyncMessageLikeEvent::RoomEncrypted(SyncMessageLikeEvent::Original(event)) => {
            let (target, in_thread) = match event.content.relates_to? {
                encrypted::Relation::Reply(reply) => (reply.in_reply_to.event_id, false),
                encrypted::Relation::Thread(thread) => (thread.event_id, true),
                _ => return None,
            };
            Some(Inbound::Undecryptable {
                sender: event.sender,
                event: event.event_id,
                target,
                in_thread,
            })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use matrix_sdk::ruma::{owned_event_id, owned_user_id};
    use serde_json::{Value, json};

    use super::*;

    fn event(kind: &str, content: Value) -> Raw<AnySyncTimelineEvent> {
        Raw::new(&json!({
            "type": kind,
            "event_id": "$e",
            "sender": "@alice:example.org",
            "origin_server_ts": 1,
            "content": content,
        }))
        .unwrap()
        .cast_unchecked()
    }

    #[test]
    fn reactions_are_read() {
        assert_eq!(
            read(&event(
                "m.reaction",
                json!({"m.relates_to": {"rel_type": "m.annotation", "event_id": "$post", "key": "✅"}})
            )),
            Some(Inbound::Reaction {
                sender: owned_user_id!("@alice:example.org"),
                event: owned_event_id!("$e"),
                target: owned_event_id!("$post"),
                key: "✅".into(),
            })
        );
    }

    #[test]
    fn text_replies_are_read_plain_or_in_a_thread() {
        let reply = event(
            "m.room.message",
            json!({"msgtype": "m.text", "body": "deny no", "m.relates_to": {"m.in_reply_to": {"event_id": "$post"}}}),
        );
        assert_eq!(
            read(&reply),
            Some(Inbound::Reply {
                sender: owned_user_id!("@alice:example.org"),
                event: owned_event_id!("$e"),
                target: owned_event_id!("$post"),
                in_thread: false,
                body: "deny no".into(),
            })
        );
        let threaded = event(
            "m.room.message",
            json!({"msgtype": "m.text", "body": "approve", "m.relates_to": {
                "rel_type": "m.thread", "event_id": "$post", "is_falling_back": true,
                "m.in_reply_to": {"event_id": "$last"},
            }}),
        );
        assert!(matches!(
            read(&threaded),
            Some(Inbound::Reply { target, in_thread: true, .. }) if target == "$post"
        ));
    }

    #[test]
    fn what_cannot_decide_is_left_out() {
        for (kind, content) in [
            // A file's body is its name.
            (
                "m.room.message",
                json!({"msgtype": "m.file", "body": "approve", "url": "mxc://x/y", "m.relates_to": {"m.in_reply_to": {"event_id": "$post"}}}),
            ),
            // Conversation, not a reply.
            (
                "m.room.message",
                json!({"msgtype": "m.text", "body": "approve"}),
            ),
            // An edit.
            (
                "m.room.message",
                json!({"msgtype": "m.text", "body": "* approve", "m.new_content": {"msgtype": "m.text", "body": "approve"}, "m.relates_to": {"rel_type": "m.replace", "event_id": "$post"}}),
            ),
            // An encrypted event that relates to nothing.
            (
                "m.room.encrypted",
                json!({"algorithm": "m.megolm.v1.aes-sha2", "ciphertext": "x", "session_id": "s", "device_id": "D", "sender_key": "k"}),
            ),
            ("m.room.redaction", json!({"redacts": "$post"})),
        ] {
            assert_eq!(
                read(&event(kind, content.clone())),
                None,
                "{kind} {content}"
            );
        }
        let state: Raw<AnySyncTimelineEvent> = Raw::new(&json!({
            "type": "m.room.name", "state_key": "", "event_id": "$s", "sender": "@alice:example.org",
            "origin_server_ts": 1, "content": {"name": "x"},
        }))
        .unwrap()
        .cast_unchecked();
        assert_eq!(read(&state), None);
    }

    #[test]
    fn a_reply_that_could_not_be_decrypted_is_known_by_what_it_relates_to() {
        let encrypted = event(
            "m.room.encrypted",
            json!({"algorithm": "m.megolm.v1.aes-sha2", "ciphertext": "x", "session_id": "s",
                   "device_id": "D", "sender_key": "k",
                   "m.relates_to": {"m.in_reply_to": {"event_id": "$post"}}}),
        );
        assert_eq!(
            read(&encrypted),
            Some(Inbound::Undecryptable {
                sender: owned_user_id!("@alice:example.org"),
                event: owned_event_id!("$e"),
                target: owned_event_id!("$post"),
                in_thread: false,
            })
        );
    }
}
