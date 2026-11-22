//! The name of a user at Warpgate, and the login names that lead to it.
//!
//! An SSH client logs in to Warpgate under a name that says both who it is and where it
//! wants to go, `alice:db-1`. Warpgate reads such a name like this:
//!
//! - one that begins with `ticket-` is no user's: what follows is a ticket's secret;
//! - one with a `#` in it is the user before the first `#`, for the target after it;
//! - any other is the user before the first `:`, for the target after it; with no `:`
//!   either, it is a user and no target.
//!
//! So a user can be given a name at Warpgate that no login can say. [`Username`] is a name
//! that can be said, and it makes and reads the logins by the rules above.

use std::str::FromStr;

/// What a login name begins with when it is a ticket's and no user's.
const TICKET_PREFIX: &str = "ticket-";

/// The longest name: what Warpgate's column for names holds on the database where it holds
/// least.
pub const MAX_USERNAME_LEN: usize = 255;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum UsernameError {
    #[error("a user's name is empty")]
    Empty,
    #[error("a user's name is {len} bytes long, limit is {MAX_USERNAME_LEN}")]
    TooLong { len: usize },
    #[error(
        "a user's name contains {ch:?} at position {position}; only lowercase ASCII letters, digits, '.', '-' and '_' are allowed"
    )]
    InvalidChar { position: usize, ch: char },
    #[error("a user's name must start with a letter or a digit")]
    Start,
    #[error("a user's name must not start with `ticket-`: Warpgate reads such a login as a ticket")]
    Ticket,
}

/// A name for a user at Warpgate that a login can say, and say in one way only.
///
/// Lowercase ASCII letters, digits, `.`, `-` and `_`, starting with a letter or a digit and
/// not with `ticket-`. `:` and `#` are what Warpgate parts the user from the target at, and
/// a capital would be a second spelling of the same user, since Warpgate takes names
/// without regard to case. Everything else means something to an SSH client, to its
/// configuration file or to `scp`'s addresses, somewhere between the one who types a login
/// and Warpgate.
#[derive(
    Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, derive_more::AsRef, derive_more::Display,
)]
#[as_ref(str)]
pub struct Username(String);

impl Username {
    pub fn new(name: impl Into<String>) -> Result<Self, UsernameError> {
        let name = name.into();
        if name.is_empty() {
            return Err(UsernameError::Empty);
        }
        if name.len() > MAX_USERNAME_LEN {
            return Err(UsernameError::TooLong { len: name.len() });
        }
        if let Some((position, ch)) = name
            .char_indices()
            .find(|(_, ch)| !matches!(ch, 'a'..='z' | '0'..='9' | '.' | '-' | '_'))
        {
            return Err(UsernameError::InvalidChar { position, ch });
        }
        // OpenSSH takes no user name that starts with `-`; the other two are kept out with
        // it, so that a name starts as names do.
        if name.starts_with(['.', '-', '_']) {
            return Err(UsernameError::Start);
        }
        if name.starts_with(TICKET_PREFIX) {
            return Err(UsernameError::Ticket);
        }
        Ok(Self(name))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The name to log in under to reach `target` as this user: `user:target`, or
    /// `user#target` where the target's own name has a `#` in it, at which Warpgate would
    /// otherwise part the two. With an empty `target` it is the login that names none.
    pub fn login(&self, target: &str) -> String {
        let separator = if target.contains('#') { '#' } else { ':' };
        format!("{}{separator}{target}", self.0)
    }

    /// The target `login` asks for, if it is a login of this user as Warpgate reads one
    /// (see the module); empty where it names none. None for anyone else's login, a
    /// ticket's included.
    ///
    /// The user's part has to be this name letter for letter. Warpgate would take it in
    /// capitals too, and nothing is lost by not doing so: what passes here is this user to
    /// Warpgate, and nothing that is another's passes.
    pub fn target_of<'a>(&self, login: &'a str) -> Option<&'a str> {
        if login.starts_with(TICKET_PREFIX) {
            return None;
        }
        let separator = if login.contains('#') { '#' } else { ':' };
        let (user, target) = login.split_once(separator).unwrap_or((login, ""));
        (user == self.0).then_some(target)
    }
}

impl FromStr for Username {
    type Err = UsernameError;

    fn from_str(name: &str) -> Result<Self, UsernameError> {
        Self::new(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A login name as Warpgate 0.30.4 reads it (`AuthSelector` in its source), written
    /// again here to hold this module's logins against: the user and the target, or none
    /// for a ticket.
    fn as_warpgate_reads(login: &str) -> Option<(String, String)> {
        if login.strip_prefix("ticket-").is_some() {
            return None;
        }
        let separator = if login.contains('#') { '#' } else { ':' };
        let mut parts = login.splitn(2, separator);
        let username = parts.next().unwrap_or("").to_string();
        let target = parts.next().unwrap_or("").to_string();
        Some((username, target))
    }

    #[test]
    fn a_name_is_one_a_login_can_say() {
        for name in [
            "mk.user.alice.dev-1",
            "mk.group.infra.builder_2",
            "a",
            "0day",
            "tickets",
            "ticket",
            "my-ticket-1",
        ] {
            let username = Username::new(name).unwrap();
            assert_eq!(username.as_str(), name);
            assert_eq!(username.to_string(), name);
            assert_eq!(name.parse::<Username>().unwrap(), username);
        }
        assert_eq!(Username::new(""), Err(UsernameError::Empty));
        let long = "a".repeat(MAX_USERNAME_LEN);
        assert!(Username::new(long.clone()).is_ok());
        assert_eq!(
            Username::new(format!("{long}a")),
            Err(UsernameError::TooLong { len: 256 })
        );
        for (name, position, ch) in [
            ("alice:db", 5, ':'),
            ("alice#db", 5, '#'),
            ("Alice", 0, 'A'),
            ("mk.ärger", 3, 'ä'),
            ("alice smith", 5, ' '),
            ("alice@example.com", 5, '@'),
            ("alice/dev", 5, '/'),
            ("100%", 3, '%'),
            ("${USER}", 0, '$'),
            ("a\\b", 1, '\\'),
            ("a\nb", 1, '\n'),
        ] {
            assert_eq!(
                Username::new(name),
                Err(UsernameError::InvalidChar { position, ch }),
                "{name:?}"
            );
        }
        for name in ["-rf", ".hidden", "_alice"] {
            assert_eq!(Username::new(name), Err(UsernameError::Start), "{name}");
        }
        for name in ["ticket-", "ticket-s3cret", "ticket-.x"] {
            assert_eq!(Username::new(name), Err(UsernameError::Ticket), "{name}");
        }
    }

    #[test]
    fn a_login_made_here_is_read_by_warpgate_as_that_user_and_that_target() {
        let names = ["mk.user.alice.dev-1", "a", "my-ticket-1", "ticket"];
        let targets = [
            "db-1",
            "",
            "with:a colon",
            "with#a hash",
            "with:both#of them",
            "#",
            ":",
            "ticket-1",
            "ünïcode",
        ];
        for name in names {
            let username = Username::new(name).unwrap();
            for target in targets {
                let login = username.login(target);
                assert_eq!(
                    as_warpgate_reads(&login),
                    Some((name.to_owned(), target.to_owned())),
                    "{login:?}"
                );
                assert_eq!(username.target_of(&login), Some(target), "{login:?}");
            }
        }
        let alice = Username::new("alice").unwrap();
        assert_eq!(alice.login("db-1"), "alice:db-1");
        assert_eq!(alice.login("db#1"), "alice#db#1");
        assert_eq!(alice.login(""), "alice:");
    }

    #[test]
    fn a_login_is_this_users_only_as_warpgate_would_read_it() {
        let alice = Username::new("alice").unwrap();
        // Hers: with a target, with none, and with a `#`, which then parts the two.
        for (login, target) in [
            ("alice:db-1", "db-1"),
            ("alice:", ""),
            ("alice", ""),
            ("alice#db-1", "db-1"),
            ("alice#a:b", "a:b"),
            ("alice:db:1", "db:1"),
        ] {
            assert_eq!(alice.target_of(login), Some(target), "{login}");
            let read = as_warpgate_reads(login).unwrap();
            assert_eq!(read, ("alice".to_owned(), target.to_owned()), "{login}");
        }
        // Not hers. The fourth is the one a pattern such as `alice:*` would let through:
        // with a `#` in it, Warpgate reads it as the user `alice:db`.
        for login in [
            "bob:db-1",
            "alice2:db-1",
            "alic:db-1",
            "alice:db#1",
            "alice.dev:db-1",
            "Alice:db-1",
            "ALICE",
            ":db-1",
            "#db-1",
            "",
            "ticket-alice:db-1",
            "ticket-",
        ] {
            assert_eq!(alice.target_of(login), None, "{login:?}");
            // What it does not pass is nothing Warpgate would read as her name, letter for
            // letter.
            assert_ne!(
                as_warpgate_reads(login).map(|(user, _)| user),
                Some("alice".to_owned()),
                "{login:?}"
            );
        }
    }
}
