//! Which Warpgate it is. Releases differ in what they do by themselves when access ends, and
//! in what an administrator of limited rights can still do; ProxyBox leans on both.

use std::fmt;

/// A Warpgate release, as Warpgate names itself (`v0.30.4`).
///
/// What follows the three numbers is left out: a build made after a release is named after
/// it (`v0.30.3-53-g5b247cbb`) and counts as that release, since its name does not say what
/// it has beyond.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    major: u32,
    minor: u32,
    patch: u32,
}

impl Version {
    pub const fn new(major: u32, minor: u32, patch: u32) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

    /// The release `name` says, or none where it names none: `unknown`, which a Warpgate
    /// built outside its repository calls itself.
    pub fn parse(name: &str) -> Option<Self> {
        let name = name.strip_prefix('v').unwrap_or(name);
        let release = name.split('-').next()?;
        let mut numbers = release.split('.').map(|number| {
            // `u32::from_str` takes a sign; a release's numbers have none.
            number
                .bytes()
                .all(|byte| byte.is_ascii_digit())
                .then(|| number.parse::<u32>().ok())
                .flatten()
        });
        let version = Self::new(numbers.next()??, numbers.next()??, numbers.next()??);
        numbers.next().is_none().then_some(version)
    }

    /// Whether Warpgate itself ends the sessions a role let in when the role is taken away
    /// or runs out: at once when it is taken away, within seconds when it runs out. Since
    /// 0.30.2. Before, new logins are refused and a session already open stays open until
    /// someone closes it.
    pub fn ends_sessions_with_their_role(self) -> bool {
        self >= Self::new(0, 30, 2)
    }

    /// Whether Warpgate keeps an administrator from changing a user who holds admin
    /// permissions the administrator does not. Since 0.30.4. Before, whoever may edit users
    /// may give any administrator a password, and so is one in all but name.
    pub fn guards_administrators(self) -> bool {
        self >= Self::new(0, 30, 4)
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_release_is_read_from_the_name_warpgate_gives_itself() {
        assert_eq!(Version::parse("v0.30.4"), Some(Version::new(0, 30, 4)));
        assert_eq!(Version::parse("0.29.1"), Some(Version::new(0, 29, 1)));
        assert_eq!(Version::parse("v1.2.3").unwrap().to_string(), "1.2.3");
        // Builds after a release, or ahead of one, count as the release they are named after.
        for name in [
            "v0.30.3-53-g5b247cbb",
            "v0.30.3-53-g5b247cbb-modified",
            "v0.30.3-modified",
        ] {
            assert_eq!(Version::parse(name), Some(Version::new(0, 30, 3)), "{name}");
        }
        assert_eq!(
            Version::parse("v0.30.0-beta.3"),
            Some(Version::new(0, 30, 0))
        );
        for name in [
            "unknown", "", "v", "v0.30", "0.30.4.1", "v0.x.1", "v0.+30.4", "5b247cbb",
        ] {
            assert_eq!(Version::parse(name), None, "{name:?}");
        }
    }

    #[test]
    fn releases_come_in_order_and_say_what_they_do_by_themselves() {
        let release = |name: &str| Version::parse(name).unwrap();
        assert!(release("v0.29.1") < release("v0.30.0"));
        assert!(release("v0.30.4") < release("v0.30.10"));
        assert!(release("v0.30.10") < release("v1.0.0"));

        // Tried against Warpgate itself (`warpgate_for_real` in ProxyBox's tests): 0.29.1,
        // 0.30.0 and 0.30.1 leave a session open when its role ends, 0.30.2 and 0.30.4 end it.
        for (name, ends) in [
            ("v0.29.1", false),
            ("v0.30.0", false),
            ("v0.30.1", false),
            ("v0.30.2", true),
            ("v0.30.4", true),
            ("v0.31.0", true),
        ] {
            assert_eq!(
                release(name).ends_sessions_with_their_role(),
                ends,
                "{name}"
            );
        }
        // Tried there too: 0.29.1 and 0.30.3 let a token that may edit users give the
        // administrator a password, and 0.30.4 answers 403. By hand, 0.30.3 also let it
        // delete the administrator.
        for (name, guards) in [
            ("v0.29.1", false),
            ("v0.30.2", false),
            ("v0.30.3", false),
            ("v0.30.3-53-g5b247cbb", false),
            ("v0.30.4", true),
            ("v1.0.0", true),
        ] {
            assert_eq!(release(name).guards_administrators(), guards, "{name}");
        }
    }
}
