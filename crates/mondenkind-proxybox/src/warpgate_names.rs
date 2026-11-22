//! The names of the users ProxyBox makes at Warpgate: one for each environment of each
//! owner, `mk.user.alice.dev` for alice's `dev` and `mk.group.infra.builder-1` for the
//! group's `builder-1`.
//!
//! A name is four parts with dots between them: a prefix (`[warpgate] user_prefix`), whether
//! the owner is a user or a group, the owner, the environment. No identifier of mondenkind's
//! has a dot in it and neither has the prefix, so the parts of a name are always these four:
//! two environments never come to the same name, and neither do two ProxyBoxes that share a
//! Warpgate under different prefixes. `:` and `#`, which would read better, are where
//! Warpgate parts a login's user from its target.
//!
//! Every name that begins with the prefix and a dot is ProxyBox's to give, whatever
//! follows ([`UserPrefix::holds`]): a user at Warpgate under such a name that ProxyBox did
//! not make is removed there. So the prefix is one ProxyBox's alone, and nobody else makes
//! users under it: two ProxyBoxes under one prefix would remove each other's.

use mondenkind_core::{EnvironmentId, Principal};
use mondenkind_warpgate::{Username, UsernameError};

/// What the names begin with unless the configuration says otherwise.
pub const DEFAULT_USER_PREFIX: &str = "mk";

/// The longest prefix, in bytes. With it, the longest owner and the longest environment a
/// name is 168 bytes, well within what Warpgate keeps (255).
pub const MAX_USER_PREFIX_LEN: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum UserPrefixError {
    #[error("it is empty")]
    Empty,
    #[error("it is {len} bytes long, limit is {MAX_USER_PREFIX_LEN}")]
    TooLong { len: usize },
    #[error(
        "it contains {ch:?} at position {position}; only lowercase ASCII letters, digits and '-' are allowed"
    )]
    InvalidChar { position: usize, ch: char },
    #[error("it must not start or end with '-'")]
    LeadingOrTrailingHyphen,
    #[error("it must not start with `ticket-`: Warpgate reads such a login as a ticket")]
    Ticket,
}

/// What the names of this ProxyBox's users at Warpgate begin with.
///
/// Made of what an identifier of mondenkind's is made of: lowercase ASCII letters, digits
/// and `-`, not at either end. No dot, so that the prefix is one part of a name and never
/// two.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserPrefix(String);

impl UserPrefix {
    pub fn new(prefix: &str) -> Result<Self, UserPrefixError> {
        if prefix.is_empty() {
            return Err(UserPrefixError::Empty);
        }
        if prefix.len() > MAX_USER_PREFIX_LEN {
            return Err(UserPrefixError::TooLong { len: prefix.len() });
        }
        if let Some((position, ch)) = prefix
            .char_indices()
            .find(|(_, ch)| !matches!(ch, 'a'..='z' | '0'..='9' | '-'))
        {
            return Err(UserPrefixError::InvalidChar { position, ch });
        }
        if prefix.starts_with('-') || prefix.ends_with('-') {
            return Err(UserPrefixError::LeadingOrTrailingHyphen);
        }
        // A name that begins so is no user's to Warpgate, whatever follows.
        if prefix.starts_with("ticket-") {
            return Err(UserPrefixError::Ticket);
        }
        Ok(Self(prefix.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The name of the user for the environment called `environment` that is `owner`'s.
    ///
    /// With identifiers as mondenkind has them today this is always a name. It is not said
    /// to be one for good: should an identifier ever hold what a name cannot, that
    /// environment has no user at Warpgate, and ProxyBox goes on.
    pub fn username(
        &self,
        owner: &Principal,
        environment: &EnvironmentId,
    ) -> Result<Username, UsernameError> {
        let (kind, owner) = match owner {
            Principal::User(user) => ("user", user.as_str()),
            Principal::Group(group) => ("group", group.as_str()),
        };
        Username::new(format!("{}.{kind}.{owner}.{environment}", self.0))
    }

    /// Whether a user called `username` at Warpgate is under this prefix: its name begins
    /// with the prefix and a dot, however it is written, since Warpgate takes names
    /// without regard to case. What follows may be anything, the names ProxyBox gives or
    /// not: `mk.tanaka` is under `mk` as `mk.user.alice.dev` is, and `mk` and `mkx.dev`
    /// are not.
    pub fn holds(&self, username: &str) -> bool {
        let name = username.to_lowercase();
        name.strip_prefix(self.0.as_str())
            .is_some_and(|rest| rest.starts_with('.'))
    }
}

impl Default for UserPrefix {
    fn default() -> Self {
        Self(DEFAULT_USER_PREFIX.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use mondenkind_core::MAX_ID_LEN;
    use mondenkind_warpgate::MAX_USERNAME_LEN;

    use super::*;

    fn named(prefix: &UserPrefix, owner: &str, environment: &str) -> String {
        prefix
            .username(
                &owner.parse().unwrap(),
                &EnvironmentId::new(environment).unwrap(),
            )
            .unwrap()
            .as_str()
            .to_owned()
    }

    #[test]
    fn a_user_is_named_after_the_environment_and_whose_it_is() {
        let prefix = UserPrefix::default();
        assert_eq!(prefix.as_str(), "mk");
        assert_eq!(named(&prefix, "user:alice", "dev"), "mk.user.alice.dev");
        assert_eq!(
            named(&prefix, "group:infra", "builder-1"),
            "mk.group.infra.builder-1"
        );
        // Another ProxyBox at the same Warpgate, under its own prefix.
        let other = UserPrefix::new("proxybox-2").unwrap();
        assert_eq!(
            named(&other, "user:alice", "dev"),
            "proxybox-2.user.alice.dev"
        );
    }

    #[test]
    fn no_two_environments_come_to_one_name() {
        let prefix = UserPrefix::default();
        let names = [
            // A user and a group of one name, an environment of one name for each.
            named(&prefix, "user:infra", "dev"),
            named(&prefix, "group:infra", "dev"),
            // Hyphens in the owner and in the environment do not run into each other.
            named(&prefix, "user:a-b", "c"),
            named(&prefix, "user:a", "b-c"),
            // Nor does an owner called as the other kind is.
            named(&prefix, "user:group", "user"),
            named(&prefix, "group:user", "group"),
        ];
        let distinct: std::collections::BTreeSet<&String> = names.iter().collect();
        assert_eq!(distinct.len(), names.len(), "{names:?}");
        // Four parts, always: the parts themselves have no dot.
        for name in &names {
            assert_eq!(name.split('.').count(), 4, "{name}");
        }
        // Under another prefix they are other names, also where one prefix begins as the
        // other does.
        let longer = UserPrefix::new("mk-2").unwrap();
        assert_ne!(
            named(&prefix, "user:alice", "dev"),
            named(&longer, "user:alice", "dev")
        );
    }

    #[test]
    fn the_longest_identifiers_under_the_longest_prefix_still_make_a_name() {
        let prefix = UserPrefix::new(&"p".repeat(MAX_USER_PREFIX_LEN)).unwrap();
        let longest = "x".repeat(MAX_ID_LEN);
        let name = named(&prefix, &format!("group:{longest}"), &longest);
        assert_eq!(name.len(), 168);
        assert!(name.len() <= MAX_USERNAME_LEN);
        // Everything an identifier may hold, a name may hold.
        assert_eq!(
            named(&UserPrefix::default(), "user:a0-z9", "0-a"),
            "mk.user.a0-z9.0-a"
        );
    }

    #[test]
    fn a_login_under_such_a_name_is_read_as_that_user_and_its_target() {
        let prefix = UserPrefix::default();
        let name = prefix
            .username(
                &"group:infra".parse().unwrap(),
                &EnvironmentId::new("builder-1").unwrap(),
            )
            .unwrap();
        let login = name.login("db-1");
        assert_eq!(login, "mk.group.infra.builder-1:db-1");
        assert_eq!(name.target_of(&login), Some("db-1"));
        // The user of an environment whose name this one's begins with is another.
        let shorter = prefix
            .username(
                &"group:infra".parse().unwrap(),
                &EnvironmentId::new("builder").unwrap(),
            )
            .unwrap();
        assert_eq!(shorter.target_of(&login), None);
    }

    #[test]
    fn a_prefix_is_made_of_what_identifiers_are_made_of() {
        for prefix in ["mk", "proxybox-2", "0a", "ticket", "tickets-x"] {
            assert!(UserPrefix::new(prefix).is_ok(), "{prefix}");
        }
        assert!(UserPrefix::new(&"p".repeat(MAX_USER_PREFIX_LEN)).is_ok());
        for (prefix, expected) in [
            ("", UserPrefixError::Empty),
            (
                "Mk",
                UserPrefixError::InvalidChar {
                    position: 0,
                    ch: 'M',
                },
            ),
            // A dot would make the prefix two parts of a name.
            (
                "m.k",
                UserPrefixError::InvalidChar {
                    position: 1,
                    ch: '.',
                },
            ),
            (
                "mk_1",
                UserPrefixError::InvalidChar {
                    position: 2,
                    ch: '_',
                },
            ),
            (
                "mk:",
                UserPrefixError::InvalidChar {
                    position: 2,
                    ch: ':',
                },
            ),
            ("-mk", UserPrefixError::LeadingOrTrailingHyphen),
            ("mk-", UserPrefixError::LeadingOrTrailingHyphen),
            ("ticket-office", UserPrefixError::Ticket),
        ] {
            assert_eq!(UserPrefix::new(prefix), Err(expected), "{prefix:?}");
        }
        let long = "p".repeat(MAX_USER_PREFIX_LEN + 1);
        assert_eq!(
            UserPrefix::new(&long),
            Err(UserPrefixError::TooLong {
                len: MAX_USER_PREFIX_LEN + 1
            })
        );
        assert_eq!(
            UserPrefix::new("ticket-office").unwrap_err().to_string(),
            "it must not start with `ticket-`: Warpgate reads such a login as a ticket"
        );
    }

    #[test]
    fn a_name_is_under_a_prefix_when_it_begins_with_it_and_a_dot() {
        let mk = UserPrefix::default();
        // The names ProxyBox gives, and any other that begins so, however it is written.
        for under in [
            "mk.user.alice.dev",
            "mk.group.infra.builder-1",
            "mk.tanaka",
            "mk.",
            "mk..",
            "MK.User.Alice.DEV",
            "Mk.ärger",
        ] {
            assert!(mk.holds(under), "{under:?}");
        }
        // Not the prefix alone, nor a name that only begins like it or has it further in.
        for outside in [
            "mk",
            "mkx.user.alice.dev",
            "mk-2.user.alice.dev",
            "mk_user",
            "old.mk.user.alice.dev",
            "admin",
            "",
            ".mk.",
        ] {
            assert!(!mk.holds(outside), "{outside:?}");
        }
        // Each prefix has its own: `mk` does not hold what is under `mk-2`, nor the other
        // way round.
        let other = UserPrefix::new("mk-2").unwrap();
        assert!(other.holds("mk-2.user.alice.dev") && !other.holds("mk.user.alice.dev"));
        assert!(!mk.holds("mk-2.user.alice.dev"));
    }
}
