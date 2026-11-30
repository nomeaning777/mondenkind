//! The ids definitions name people and rooms by.

use matrix_sdk::ruma::{RoomId, UserId};

/// Whether `id` is a Matrix user id, as in `@alice:example.org`.
pub fn is_user_id(id: &str) -> bool {
    id.starts_with('@') && UserId::parse(id).is_ok_and(|user| !user.localpart().is_empty())
}

/// Whether `id` is a room's id, as in `!abcdefg:example.org`: what a room is, and not one of
/// its aliases (`#infra:example.org`), which may lead to another room later.
pub fn is_room_id(id: &str) -> bool {
    id.len() > 1
        && id.starts_with('!')
        && !id.contains(char::is_whitespace)
        && RoomId::parse(id).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_ids_are_told_from_anything_else() {
        assert!(is_user_id("@alice:example.org"));
        assert!(is_user_id("@alice:example.org:8448"));
        for id in [
            "alice",
            "alice:example.org",
            "@alice",
            "!room:example.org",
            "#room:example.org",
            "",
            "@:example.org",
            "@alice:",
        ] {
            assert!(!is_user_id(id), "{id:?}");
        }
    }

    #[test]
    fn room_ids_are_told_from_aliases_and_anything_else() {
        assert!(is_room_id("!abcdefg:example.org"));
        for id in [
            "#infra:example.org",
            "@alice:example.org",
            "abcdefg:example.org",
            "",
            "!",
            "! :example.org",
        ] {
            assert!(!is_room_id(id), "{id:?}");
        }
    }
}
