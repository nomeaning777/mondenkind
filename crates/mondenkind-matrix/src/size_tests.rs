//! What the longest message takes once it is encrypted, measured with the SDK's own encryption.
//!
//! A homeserver takes an event of 65,536 bytes at most, everything counted: the encrypted
//! content, and what the server adds to it (its id, the room's, the sender's, the events it
//! follows and is authorized by, hashes and its signature). An edit carries the message's text
//! twice, and encryption writes it in base64, a third longer.

use matrix_sdk::ruma::{owned_device_id, owned_event_id, owned_room_id, owned_user_id};
use matrix_sdk_crypto::{EncryptionSettings, OlmMachine};

use crate::channel::edit_content;
use crate::render::{CONTENT_LIMIT, Message};

/// What a homeserver adds to an event's content, at the most. Synapse added 582 bytes to an
/// event that follows one other and is authorized by two; one that follows ten and is
/// authorized by four, as Synapse makes them at the most, takes 11 ids of 48 bytes more.
const ENVELOPE: usize = 2_000;
/// The most a homeserver takes.
const EVENT_LIMIT: usize = 65_536;

/// The bytes the encrypted content of a message `text` long takes, and of its edit.
async fn encrypted(text: usize) -> (usize, usize) {
    let me = owned_user_id!("@mondenkind:example.org");
    let machine = OlmMachine::new(&me, &owned_device_id!("ABCDEFGHIJ")).await;
    let room = owned_room_id!("!abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ");
    machine
        .share_room_key(
            &room,
            [me.as_ref()].into_iter(),
            EncryptionSettings::default(),
        )
        .await
        .unwrap();
    let message = Message {
        body: "x".repeat(text / 2),
        html: "x".repeat(text - text / 2),
    };
    assert_eq!(message.size(), text);
    let post = machine
        .encrypt_room_event(&room, message.content())
        .await
        .unwrap();
    let edit = edit_content(
        &owned_event_id!("$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ"),
        &message,
    );
    let edit = machine.encrypt_room_event(&room, edit).await.unwrap();
    (
        post.content.json().get().len(),
        edit.content.json().get().len(),
    )
}

#[tokio::test]
async fn an_encrypted_edit_of_the_longest_message_is_an_event_a_homeserver_takes() {
    let (post, edit) = encrypted(CONTENT_LIMIT).await;
    println!(
        "text {CONTENT_LIMIT}: post {post}, edit {edit} encrypted; {} with the envelope, of {EVENT_LIMIT}",
        edit + ENVELOPE
    );
    assert!(edit + ENVELOPE <= EVENT_LIMIT, "{edit}");
}
