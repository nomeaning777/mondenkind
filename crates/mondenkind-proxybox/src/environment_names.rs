//! The names environments have for one another.
//!
//! An environment that opens ports to the others (`serve`) is reached by them as
//! `<environment>.<domain>`, `researcher.env.mondenkind.internal`: a name only ProxyBox knows.
//! Its DNS answers the name from the address book (`docs/tcp.md`), to environments whose grants
//! reach the environment, and a connection to that address is led to the environment over
//! ProxyBox's own network, to the address the environment's definition says.
//!
//! Names under the domain are never hosts. No `domains`, `http` or `tcp` grant covers one,
//! however wide it is written, and none is ever resolved or connected to as a host: what a
//! name there stands for is decided for the environment it names, and nothing else.

use mondenkind_core::{DomainError, DomainName, EnvironmentId};

/// The domain environments are named under, unless the configuration says otherwise
/// (`[dns] environment_domain`).
pub const DEFAULT_DOMAIN: &str = "env.mondenkind.internal";

/// What a name is, as far as the environments' names go.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Named {
    /// Not under the domain: a host like any other.
    Host,
    /// The name of this environment, whether or not there is one.
    Environment(EnvironmentId),
    /// Under the domain and no environment's name: the domain itself, a name further below,
    /// or a label no environment can have. Refused, and never taken for a host.
    Nothing,
}

/// The domain environments are named under.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvironmentNames {
    domain: DomainName,
}

impl Default for EnvironmentNames {
    fn default() -> Self {
        Self::new(DEFAULT_DOMAIN).expect("the default domain is a domain name")
    }
}

impl EnvironmentNames {
    pub fn new(domain: &str) -> Result<Self, DomainError> {
        Ok(Self {
            domain: DomainName::parse(domain)?,
        })
    }

    pub fn domain(&self) -> &DomainName {
        &self.domain
    }

    /// The name of `environment` for the others. None for a name too long to be a label,
    /// which an identifier of the longest kind is, by one byte.
    pub fn name_of(&self, environment: &EnvironmentId) -> Option<DomainName> {
        DomainName::parse(&format!("{environment}.{}", self.domain)).ok()
    }

    /// What `name` is.
    pub fn classify(&self, name: &DomainName) -> Named {
        if !name.is_within(&self.domain) {
            return Named::Host;
        }
        let label = name
            .as_str()
            .strip_suffix(self.domain.as_str())
            .and_then(|rest| rest.strip_suffix('.'));
        match label.map(EnvironmentId::new) {
            Some(Ok(environment)) => Named::Environment(environment),
            // The domain itself, `a.b.<domain>` (a dot is no part of an identifier), or a
            // label with a character an identifier has not.
            Some(Err(_)) | None => Named::Nothing,
        }
    }

    /// What `host` is, as a client wrote it. A host that is no domain name at all (an
    /// address, say) is none of the environments' names.
    pub fn classify_host(&self, host: &str) -> Named {
        match DomainName::parse(host) {
            Ok(name) => self.classify(&name),
            Err(_) => Named::Host,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(text: &str) -> DomainName {
        DomainName::parse(text).unwrap()
    }

    fn environment(text: &str) -> EnvironmentId {
        EnvironmentId::new(text).unwrap()
    }

    #[test]
    fn names_under_the_domain_are_environments_or_nothing_and_never_hosts() {
        let names = EnvironmentNames::default();
        assert_eq!(names.domain().as_str(), "env.mondenkind.internal");
        assert_eq!(
            names.classify(&name("researcher-agent.env.mondenkind.internal")),
            Named::Environment(environment("researcher-agent"))
        );
        // As a client may write it: any case, a trailing dot.
        assert_eq!(
            names.classify_host("Researcher-Agent.ENV.mondenkind.internal."),
            Named::Environment(environment("researcher-agent"))
        );
        assert_eq!(
            names.classify(&name("7.env.mondenkind.internal")),
            Named::Environment(environment("7"))
        );

        for nothing in [
            "env.mondenkind.internal",
            "a.b.env.mondenkind.internal",
            "under_score.env.mondenkind.internal",
            "-x.env.mondenkind.internal",
            "x-.env.mondenkind.internal",
        ] {
            assert_eq!(names.classify(&name(nothing)), Named::Nothing, "{nothing}");
        }

        for host in [
            "example.com",
            "mondenkind.internal",
            "internal",
            "researcher-agent.environment.mondenkind.internal",
            "xenv.mondenkind.internal",
            "env.mondenkind.internal.example.com",
            "researcher-agent",
        ] {
            assert_eq!(names.classify(&name(host)), Named::Host, "{host}");
        }
        assert_eq!(names.classify_host("198.18.0.1"), Named::Host);
        assert_eq!(names.classify_host("[::1]"), Named::Host);
        assert_eq!(names.classify_host("not a name"), Named::Host);
    }

    #[test]
    fn an_environment_has_one_name_which_reads_back_as_it() {
        let names = EnvironmentNames::new("Agents.Example.").unwrap();
        assert_eq!(names.domain().as_str(), "agents.example");
        let researcher = environment("researcher-agent");
        let named = names.name_of(&researcher).unwrap();
        assert_eq!(named.as_str(), "researcher-agent.agents.example");
        assert_eq!(names.classify(&named), Named::Environment(researcher));
        // The default domain is another one.
        assert_eq!(
            names.classify(&name("researcher-agent.env.mondenkind.internal")),
            Named::Host
        );

        // An identifier may be a byte longer than a label; such an environment has no name.
        let longest = environment(&"a".repeat(64));
        assert_eq!(names.name_of(&longest), None);
        assert!(names.name_of(&environment(&"a".repeat(63))).is_some());

        assert!(EnvironmentNames::new("").is_err());
        assert!(EnvironmentNames::new("not a domain").is_err());
    }
}
