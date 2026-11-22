//! Roles at a Warpgate bastion, as permission sets name them, and where the bastion is.
//!
//! Warpgate lets a user reach a target while the user holds a role the target is attached
//! to. Which targets a role reaches is its administrators' business; a set only says which
//! roles an environment is to hold there, by their names.
//!
//! Where the bastion is, no set says ([`BastionAddress`]): the policy is told, by whoever
//! sets up what uses it, and a role then opens the way there.

use std::str::FromStr;

use crate::DomainName;

/// The longest name: what Warpgate's column for names holds on the database where it holds
/// least.
pub const MAX_WARPGATE_ROLE_LEN: usize = 255;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum WarpgateRoleError {
    #[error("a Warpgate role's name is empty")]
    Empty,
    #[error("a Warpgate role's name is {len} bytes long, limit is {MAX_WARPGATE_ROLE_LEN}")]
    TooLong { len: usize },
    #[error("Warpgate role {0:?} has a control character in its name")]
    Control(String),
    #[error("Warpgate role {0:?} begins or ends with a space; write the name without it")]
    Space(String),
}

/// A role at Warpgate, by its name there.
///
/// The name is Warpgate's administrators' to choose, and Warpgate takes it letter for
/// letter, so it is kept as written: capitals and spaces inside it are part of it
/// (`DB Admins` is not `db admins`). Refused is what nobody means as a name: nothing, a
/// line break or another control character, and space at either end.
#[derive(
    Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, derive_more::AsRef, derive_more::Display,
)]
#[as_ref(str)]
pub struct WarpgateRole(String);

impl WarpgateRole {
    pub fn new(name: impl Into<String>) -> Result<Self, WarpgateRoleError> {
        let name = name.into();
        if name.is_empty() {
            return Err(WarpgateRoleError::Empty);
        }
        if name.len() > MAX_WARPGATE_ROLE_LEN {
            return Err(WarpgateRoleError::TooLong { len: name.len() });
        }
        if name.chars().any(char::is_control) {
            return Err(WarpgateRoleError::Control(name));
        }
        if name.starts_with(char::is_whitespace) || name.ends_with(char::is_whitespace) {
            return Err(WarpgateRoleError::Space(name));
        }
        Ok(Self(name))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for WarpgateRole {
    type Err = WarpgateRoleError;

    fn from_str(name: &str) -> Result<Self, WarpgateRoleError> {
        Self::new(name)
    }
}

/// Where the Warpgate bastion takes logins: the name and the port that an environment
/// holding a role there connects to.
///
/// It is one place for every environment, and no permission set says it: a set that could
/// say where the bastion is could lead an environment's logins anywhere. Whoever sets
/// ProxyBox up says it, and the policy is told ([`crate::Policy::set_bastion`]). From then
/// on a role held there opens the way to that name on that port, and to nothing else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BastionAddress {
    host: DomainName,
    port: u16,
}

impl BastionAddress {
    pub fn new(host: DomainName, port: u16) -> Self {
        Self { host, port }
    }

    pub fn host(&self) -> &DomainName {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// Whether the bastion is the host called `name`, whatever the port.
    pub fn is_called(&self, name: &DomainName) -> bool {
        self.host == *name
    }

    /// Whether `name` on `port` is where the bastion takes logins.
    pub fn is_at(&self, name: &DomainName, port: u16) -> bool {
        self.is_called(name) && self.port == port
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_bastion_is_one_name_and_one_port() {
        let name = |name: &str| DomainName::parse(name).unwrap();
        let bastion = BastionAddress::new(name("Warpgate.Example.com"), 2222);
        assert_eq!(bastion.host().as_str(), "warpgate.example.com");
        assert_eq!(bastion.port(), 2222);
        assert!(bastion.is_at(&name("warpgate.example.com"), 2222));
        assert!(bastion.is_called(&name("warpgate.example.com")));
        // Another port of that host is not it, and neither is the port of another host,
        // one under its name included.
        assert!(!bastion.is_at(&name("warpgate.example.com"), 22));
        assert!(!bastion.is_at(&name("example.com"), 2222));
        assert!(!bastion.is_at(&name("db.warpgate.example.com"), 2222));
        assert!(!bastion.is_called(&name("db.warpgate.example.com")));
        assert!(!bastion.is_called(&name("example.com")));
    }

    #[test]
    fn a_role_is_named_as_warpgate_has_it() {
        for name in [
            "db-read",
            "DB Admins",
            "warpgate:admin",
            "trial#hosts",
            "運用",
            "a",
        ] {
            let role = WarpgateRole::new(name).unwrap();
            assert_eq!(role.as_str(), name);
            assert_eq!(role.to_string(), name);
            assert_eq!(name.parse::<WarpgateRole>().unwrap(), role);
        }
        // Letter for letter: two that differ in a capital are two.
        assert_ne!(
            WarpgateRole::new("Admins").unwrap(),
            WarpgateRole::new("admins").unwrap()
        );
        let long = "a".repeat(MAX_WARPGATE_ROLE_LEN);
        assert!(WarpgateRole::new(long.clone()).is_ok());
        assert_eq!(
            WarpgateRole::new(format!("{long}a")),
            Err(WarpgateRoleError::TooLong { len: 256 })
        );
    }

    #[test]
    fn what_nobody_means_as_a_name_is_refused() {
        assert_eq!(WarpgateRole::new(""), Err(WarpgateRoleError::Empty));
        for name in ["db\nread", "db\tread", "db\u{0}", "\u{1b}[31mred"] {
            assert_eq!(
                WarpgateRole::new(name),
                Err(WarpgateRoleError::Control(name.to_owned())),
                "{name:?}"
            );
        }
        for name in [" db-read", "db-read ", " ", "\u{3000}運用"] {
            assert_eq!(
                WarpgateRole::new(name),
                Err(WarpgateRoleError::Space(name.to_owned())),
                "{name:?}"
            );
        }
    }
}
