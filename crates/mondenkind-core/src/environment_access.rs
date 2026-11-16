//! Access from one environment to another: whose environments an environment may connect to,
//! and on which of the ports they open.
//!
//! An environment opens ports to the others in its own definition
//! ([`IsolatedEnvironment::serve`]); this is the other half, held by the environment that
//! connects. Both are needed: opening a port says what may be reached, an access says by
//! whom. The connection goes through the proxy, which passes the bytes as they are, as for
//! raw TCP to a host outside.

use std::fmt;

use crate::{
    EnvironmentId, IdError, IsolatedEnvironment, Ports, Principal, PrincipalError, TcpError,
};

/// Why written parts do not make an environment access.
#[derive(Clone, Debug, PartialEq, thiserror::Error)]
pub enum EnvironmentAccessError {
    #[error("owner {0:?}: {1}")]
    Owner(String, #[source] PrincipalError),
    #[error("environment {0:?}: {1}")]
    Environment(String, #[source] IdError),
    #[error("ports: {0}")]
    Ports(#[from] TcpError),
}

/// Raw TCP to the ports other environments open: every environment of `owner`, or the one
/// named.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvironmentAccess {
    /// Whose environments. An environment is reached only while it is this owner's: a name
    /// that passes to another owner is not what was granted.
    pub owner: Principal,
    /// The one environment meant, by name; every environment of the owner's when `None`,
    /// those made later included.
    pub environment: Option<EnvironmentId>,
    /// The ports reached, among those the environment opens.
    pub ports: Ports,
}

impl EnvironmentAccess {
    /// From the parts as written: the owner (`user:<name>` or `group:<name>`), the
    /// environment's name if one is meant, and the ports.
    pub fn from_parts(
        owner: &str,
        environment: Option<&str>,
        ports: &[String],
    ) -> Result<Self, EnvironmentAccessError> {
        Ok(Self {
            owner: owner
                .parse()
                .map_err(|error| EnvironmentAccessError::Owner(owner.to_owned(), error))?,
            environment: environment
                .map(|name| {
                    EnvironmentId::new(name).map_err(|error| {
                        EnvironmentAccessError::Environment(name.to_owned(), error)
                    })
                })
                .transpose()?,
            ports: Ports::parse(ports)?,
        })
    }

    /// The parts as written: the owner, the environment's name if one is meant, the ports.
    pub fn parts(&self) -> (String, Option<String>, Vec<String>) {
        (
            self.owner.to_string(),
            self.environment.as_ref().map(ToString::to_string),
            self.ports.parts(),
        )
    }

    /// Whether the access is for the one environment called `id`, whoever has the name now.
    pub fn names(&self, id: &EnvironmentId) -> bool {
        self.environment.as_ref() == Some(id)
    }

    /// Whether `environment` is one of those meant: the owner's, and the one named when one
    /// is.
    pub fn covers(&self, environment: &IsolatedEnvironment) -> bool {
        environment.owner == self.owner
            && self
                .environment
                .as_ref()
                .is_none_or(|id| *id == environment.id)
    }

    /// Whether a connection to `environment` on `port` is within the access. Whether the
    /// environment opens the port is the environment's to say.
    pub fn allows(&self, environment: &IsolatedEnvironment, port: u16) -> bool {
        self.covers(environment) && self.ports.contains(port)
    }
}

impl fmt::Display for EnvironmentAccess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.environment {
            Some(environment) => {
                write!(f, "environment {}/{environment}:{}", self.owner, self.ports)
            }
            None => write!(f, "environment {}/*:{}", self.owner, self.ports),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{GroupId, UserId};

    fn strings(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|p| (*p).to_owned()).collect()
    }

    fn environment(id: &str, owner: Principal) -> IsolatedEnvironment {
        IsolatedEnvironment::new(EnvironmentId::new(id).unwrap(), owner)
    }

    fn research() -> Principal {
        Principal::Group(GroupId::new("research").unwrap())
    }

    #[test]
    fn an_access_for_an_owner_covers_every_environment_of_theirs() {
        let access =
            EnvironmentAccess::from_parts("group:research", None, &strings(&["9900"])).unwrap();
        assert_eq!(access.to_string(), "environment group:research/*:9900");
        assert_eq!(
            access.parts(),
            ("group:research".to_owned(), None, strings(&["9900"]))
        );
        assert!(access.covers(&environment("researcher-agent", research())));
        assert!(access.covers(&environment("another", research())));
        assert!(access.allows(&environment("another", research()), 9900));
        assert!(!access.allows(&environment("another", research()), 22));
        assert!(!access.names(&EnvironmentId::new("another").unwrap()));

        // Not the environments of anyone else, a user of the same name included.
        let user = Principal::User(UserId::new("research").unwrap());
        assert!(!access.covers(&environment("researcher-agent", user)));
        let other = Principal::Group(GroupId::new("writers").unwrap());
        assert!(!access.covers(&environment("researcher-agent", other)));
    }

    #[test]
    fn an_access_for_one_environment_covers_it_while_it_is_the_owners() {
        let access = EnvironmentAccess::from_parts(
            "group:research",
            Some("researcher-agent"),
            &strings(&["9900", "9901-9910"]),
        )
        .unwrap();
        assert_eq!(
            access.to_string(),
            "environment group:research/researcher-agent:9900-9910"
        );
        assert_eq!(
            access.parts(),
            (
                "group:research".to_owned(),
                Some("researcher-agent".to_owned()),
                strings(&["9900-9910"])
            )
        );
        assert!(access.allows(&environment("researcher-agent", research()), 9905));
        assert!(!access.covers(&environment("another", research())));
        assert!(access.names(&EnvironmentId::new("researcher-agent").unwrap()));

        // The name with another owner is another environment: named, and not covered.
        let other = Principal::Group(GroupId::new("writers").unwrap());
        assert!(!access.covers(&environment("researcher-agent", other)));
    }

    #[test]
    fn parts_that_make_no_access_say_which() {
        let ports = strings(&["9900"]);
        assert!(matches!(
            EnvironmentAccess::from_parts("research", None, &ports),
            Err(EnvironmentAccessError::Owner(owner, PrincipalError::Form)) if owner == "research"
        ));
        assert!(matches!(
            EnvironmentAccess::from_parts("group:research", Some("Researcher"), &ports),
            Err(EnvironmentAccessError::Environment(name, _)) if name == "Researcher"
        ));
        assert_eq!(
            EnvironmentAccess::from_parts("group:research", None, &[]),
            Err(EnvironmentAccessError::Ports(TcpError::NoPorts))
        );
        assert_eq!(
            EnvironmentAccess::from_parts("group:research", None, &strings(&["0"])),
            Err(EnvironmentAccessError::Ports(TcpError::Zero))
        );
    }
}
