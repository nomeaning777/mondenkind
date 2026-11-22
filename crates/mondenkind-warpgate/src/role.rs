//! Roles at Warpgate, and which of them a user holds.
//!
//! A role is what Warpgate's administrators attach targets to and give to users: a user
//! reaches a target while it holds a role the target is attached to.

use jiff::Timestamp;
use serde::Deserialize;

/// What Warpgate knows a role by. A role's name can be changed; this cannot.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize, derive_more::Display,
)]
#[serde(transparent)]
pub struct RoleId(uuid::Uuid);

/// A role at Warpgate.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Role {
    pub id: RoleId,
    /// Its name, which Warpgate takes letter for letter: `Admins` and `admins` are two.
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// Whether Warpgate gives it to every user at the moment the user is made.
    #[serde(default)]
    pub is_default: bool,
}

/// A role as one user holds it, or held it: Warpgate keeps the ones that have ended.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Assignment {
    #[serde(rename = "id")]
    pub role: RoleId,
    /// The role's name.
    pub name: String,
    /// When it ends by itself; never, where there is none.
    #[serde(default)]
    pub expires_at: Option<Timestamp>,
    /// Whether it is in force: neither taken away nor run out.
    #[serde(rename = "is_active")]
    pub active: bool,
}

/// `at` without what is left of its second. An end is kept and compared to the second, so
/// that a database that keeps less than was sent does not make it look changed; and what
/// is dropped is dropped, so that a role never ends later than was asked.
///
/// [`Api::grant`](crate::Api::grant) asks for an end as this gives it, so whoever holds an
/// end Warpgate keeps against one it means to ask for compares with this too: otherwise an
/// end with a part of a second in it would look other than the one kept, every time.
pub fn to_the_second(at: Timestamp) -> Timestamp {
    Timestamp::from_second(at.as_second()).expect("a second of a timestamp is one itself")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roles_and_what_a_user_holds_are_read_as_warpgate_sends_them() {
        // As Warpgate 0.30.4 answers.
        let role: Role = serde_json::from_str(
            r#"{
                "description": "mondenkind trial",
                "id": "4badee8d-7817-417c-82c2-318181fc4128",
                "is_default": false,
                "name": "trial-hosts"
            }"#,
        )
        .unwrap();
        assert_eq!(role.id.to_string(), "4badee8d-7817-417c-82c2-318181fc4128");
        assert_eq!(role.name, "trial-hosts");
        assert!(!role.is_default);

        let held: Assignment = serde_json::from_str(
            r#"{
                "description": "mondenkind trial",
                "expires_at": "2026-11-18T03:39:12Z",
                "granted_at": "2026-11-18T03:29:12.67668923Z",
                "id": "4badee8d-7817-417c-82c2-318181fc4128",
                "is_active": true,
                "is_expired": false,
                "name": "trial-hosts"
            }"#,
        )
        .unwrap();
        assert_eq!(held.role, role.id);
        assert_eq!(held.name, "trial-hosts");
        assert_eq!(
            held.expires_at,
            Some("2026-11-18T03:39:12Z".parse().unwrap())
        );
        assert!(held.active);

        // One that never ends, as a role given to everyone is held.
        let for_good: Assignment = serde_json::from_str(
            r#"{
                "description": "default",
                "expires_at": null,
                "granted_at": "2026-11-18T03:28:50.528517739Z",
                "id": "ec7a66aa-d64d-4683-9046-7af61996c22d",
                "is_active": true,
                "is_expired": false,
                "name": "everyone"
            }"#,
        )
        .unwrap();
        assert_eq!(for_good.expires_at, None);
    }

    #[test]
    fn an_end_is_kept_to_the_second_and_never_later_than_asked() {
        let asked: Timestamp = "2026-11-18T03:39:12.999999999Z".parse().unwrap();
        let kept = to_the_second(asked);
        assert_eq!(kept, "2026-11-18T03:39:12Z".parse::<Timestamp>().unwrap());
        assert!(kept <= asked);
        assert_eq!(to_the_second(kept), kept);
    }
}
