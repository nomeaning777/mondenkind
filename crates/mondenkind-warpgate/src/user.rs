//! A user at Warpgate, as its administrators' API has one.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// SSH, as a user's policy names the ways to log in.
const SSH: &str = "ssh";
/// A key, as a user's policy names the kinds of credential.
const PUBLIC_KEY: &str = "PublicKey";

/// What Warpgate knows a user by. A user's name can be changed; this cannot.
///
/// It is a UUID, and is made of one and gives one back for whoever keeps it between two
/// starts: what was written down of a user Warpgate made is what the user is read by again.
#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Deserialize,
    derive_more::Display,
    derive_more::From,
)]
#[serde(transparent)]
pub struct UserId(uuid::Uuid);

impl From<UserId> for uuid::Uuid {
    fn from(id: UserId) -> Self {
        id.0
    }
}

/// A user at Warpgate: who it is, what a login as it needs, and where one may come from.
///
/// Warpgate replaces all of this together when a user is saved ([`crate::Api::save_user`]),
/// so a user to save is one Warpgate gave, changed: what is left as it came stays as it is
/// there, also what this crate has no use for.
///
/// These are the fields a save takes at 0.30.4, all of them. What a later release takes
/// besides is not carried here, and a save would leave it out, which Warpgate may read as
/// taking it away: a field it adds is to be added here before users are saved at that
/// release.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct User {
    #[serde(skip_serializing)]
    pub id: UserId,
    /// The name it logs in under. Warpgate compares names without regard to case.
    pub username: String,
    #[serde(default)]
    pub description: String,
    /// For each way to log in (`ssh`, `http`, ...), the kinds of credential a login must
    /// show, all of them. Where a way is not named or has none, Warpgate's own rule holds:
    /// any one credential the user has will do.
    #[serde(default)]
    credential_policy: Option<BTreeMap<String, Option<Vec<String>>>>,
    /// A limit on what passes through the user's sessions, when an administrator set one.
    #[serde(default)]
    pub rate_limit_bytes_per_second: Option<u64>,
    /// The addresses a login may come from, as networks (`10.0.0.0/8`); from anywhere when
    /// none are given.
    #[serde(default)]
    pub allowed_ip_ranges: Option<Vec<String>>,
}

impl User {
    /// Whether `name` is this user's to Warpgate, which takes names without regard to
    /// case: it puts a name it is asked for in small letters, those outside ASCII too, and
    /// so does this. `ÄRGER` is the user kept as `ärger`, which could not be made again
    /// under either name.
    pub fn is_named(&self, name: &str) -> bool {
        self.username.to_lowercase() == name.to_lowercase()
    }

    /// The kinds of credential an SSH login as this user must show, where the user says so.
    pub fn ssh_needs(&self) -> Option<&[String]> {
        self.credential_policy.as_ref()?.get(SSH)?.as_deref()
    }

    /// Whether an SSH login as this user needs its key and nothing else.
    pub fn logs_in_by_key_alone(&self) -> bool {
        self.ssh_needs() == Some(&[PUBLIC_KEY.to_owned()])
    }

    /// Has SSH logins as this user need its key and nothing else: a password someone gives
    /// the user later does not log it in. The other ways to log in are left as they are.
    pub fn log_in_by_key_alone(&mut self) {
        self.credential_policy
            .get_or_insert_default()
            .insert(SSH.to_owned(), Some(vec![PUBLIC_KEY.to_owned()]));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A user as Warpgate 0.30.4 sends one that was just made.
    const AS_MADE: &str = r#"{
        "allowed_ip_ranges": null,
        "credential_policy": {
            "http": null, "kubernetes": null, "mysql": null, "postgres": null,
            "rdp": null, "ssh": null, "vnc": null
        },
        "description": "mondenkind: environment dev-1 of user:alice",
        "id": "30087be9-cb0f-4071-9e87-b5cb3f62b165",
        "ldap_server_id": null,
        "rate_limit_bytes_per_second": null,
        "username": "mk.user.alice.dev-1"
    }"#;

    #[test]
    fn a_user_is_read_as_warpgate_sends_it() {
        let user: User = serde_json::from_str(AS_MADE).unwrap();
        assert_eq!(user.id.to_string(), "30087be9-cb0f-4071-9e87-b5cb3f62b165");
        assert_eq!(user.username, "mk.user.alice.dev-1");
        assert_eq!(
            user.description,
            "mondenkind: environment dev-1 of user:alice"
        );
        assert_eq!(user.ssh_needs(), None);
        assert!(!user.logs_in_by_key_alone());
        assert_eq!(user.allowed_ip_ranges, None);

        // Its name is its own however it is written, capitals outside ASCII too, and a
        // part of it, or more than it, is not its name.
        assert!(user.is_named("mk.user.alice.dev-1"));
        assert!(user.is_named("MK.User.Alice.DEV-1"));
        for other in ["mk.user.alice.dev", "mk.user.alice.dev-12", ""] {
            assert!(!user.is_named(other), "{other:?}");
        }
        let mut umlaut = user.clone();
        umlaut.username = "ärger".to_owned();
        assert!(umlaut.is_named("ÄRGER") && umlaut.is_named("Ärger"));
        assert!(!umlaut.is_named("arger"));

        // One from before users had a policy, and one whose id is no id: the first is read,
        // the second is not, so that nothing but an id ends up in an address.
        let bare = r#"{ "id": "30087be9-cb0f-4071-9e87-b5cb3f62b165", "username": "old" }"#;
        assert_eq!(
            serde_json::from_str::<User>(bare).unwrap().ssh_needs(),
            None
        );
        let odd = r#"{ "id": "../roles", "username": "odd" }"#;
        assert!(serde_json::from_str::<User>(odd).is_err());
    }

    #[test]
    fn logging_in_by_key_alone_changes_ssh_and_nothing_else() {
        let mut user: User = serde_json::from_str(
            r#"{
                "id": "30087be9-cb0f-4071-9e87-b5cb3f62b165",
                "username": "mk.user.alice.dev-1",
                "description": "as an administrator left it",
                "credential_policy": { "http": ["Password", "Totp"], "ssh": ["Password"] },
                "rate_limit_bytes_per_second": 1000000,
                "allowed_ip_ranges": ["10.0.0.0/8"]
            }"#,
        )
        .unwrap();
        assert_eq!(user.ssh_needs(), Some(&["Password".to_owned()][..]));
        assert!(!user.logs_in_by_key_alone());
        user.log_in_by_key_alone();
        assert!(user.logs_in_by_key_alone());

        // What is saved: everything Warpgate replaces, as it was but for SSH, and no id.
        assert_eq!(
            serde_json::to_value(&user).unwrap(),
            serde_json::json!({
                "username": "mk.user.alice.dev-1",
                "description": "as an administrator left it",
                "credential_policy": { "http": ["Password", "Totp"], "ssh": ["PublicKey"] },
                "rate_limit_bytes_per_second": 1000000,
                "allowed_ip_ranges": ["10.0.0.0/8"],
            })
        );

        // Where the user had no policy at all, it gets one that says SSH alone.
        let mut bare: User = serde_json::from_str(
            r#"{ "id": "30087be9-cb0f-4071-9e87-b5cb3f62b165", "username": "old" }"#,
        )
        .unwrap();
        bare.log_in_by_key_alone();
        assert!(bare.logs_in_by_key_alone());
        assert_eq!(
            serde_json::to_value(&bare).unwrap()["credential_policy"],
            serde_json::json!({ "ssh": ["PublicKey"] })
        );
    }
}
