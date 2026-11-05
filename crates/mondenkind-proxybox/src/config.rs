//! The configuration file.
//!
//! The file is written by humans, so its shape favours brevity over a one-to-one mapping of the
//! model: permission sets list their permissions per kind, and identifiers are plain strings.
//! [`Config::into_policy`] is the only place that turns it into a [`Policy`]; other sources of
//! policy, such as a data store, would build a [`Policy`] the same way.
//!
//! ```toml
//! [dns]
//! listen = ["0.0.0.0:53"]
//! upstream = ["1.1.1.1:53", "1.0.0.1:53"]
//!
//! [http]
//! listen = ["0.0.0.0:3128"]
//!
//! [permission_sets.nodejs]
//! domains = ["*.npmjs.org", "nodejs.org", "regex:cdn[0-9]+\\.example\\.com"]
//!
//! [users.alice]
//! permission_sets = ["nodejs"]
//!
//! [groups.infra]
//! permission_sets = ["cloud"]
//!
//! [environments.dev]
//! owner = "user:alice"
//! addresses = ["10.0.0.5/32"]
//! additional_groups = ["infra"]
//! ```
//!
//! A domain is matched exactly, unless it starts with `*.`, which also matches every name below
//! it (`*.example.com` matches `example.com` and `api.example.com`), or with `regex:`, which
//! matches the whole name against the regular expression.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use ipnet::IpNet;
use mondenkind_core::{
    DomainMatcher, DomainName, EnvironmentId, GroupId, IsolatedEnvironment, Permission,
    PermissionSet, PermissionSetId, Policy, Principal, UserId,
};
use serde::Deserialize;

/// Prefix marking a domain entry as a regular expression.
const REGEX_PREFIX: &str = "regex:";
/// Prefix marking a domain entry as a suffix.
const SUFFIX_PREFIX: &str = "*.";

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("invalid TOML: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("permission set name {0:?}: {1}")]
    PermissionSetId(String, #[source] mondenkind_core::IdError),
    #[error("user name {0:?}: {1}")]
    UserId(String, #[source] mondenkind_core::IdError),
    #[error("group name {0:?}: {1}")]
    GroupId(String, #[source] mondenkind_core::IdError),
    #[error("environment name {0:?}: {1}")]
    EnvironmentId(String, #[source] mondenkind_core::IdError),
    #[error("permission set {set}: domain {entry:?}: {source}")]
    Domain {
        set: String,
        entry: String,
        #[source]
        source: mondenkind_core::DomainError,
    },
    #[error("permission set {set}: domain {entry:?}: {source}")]
    Regex {
        set: String,
        entry: String,
        #[source]
        source: regex::Error,
    },
    #[error(
        "environment {environment}: owner {owner:?} must be \"user:<name>\" or \"group:<name>\""
    )]
    Owner { environment: String, owner: String },
    #[error(transparent)]
    Policy(#[from] mondenkind_core::PolicyError),
}

/// The whole configuration file.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub dns: DnsConfig,
    #[serde(default)]
    pub http: HttpConfig,
    #[serde(default)]
    pub permission_sets: BTreeMap<String, PermissionSetConfig>,
    #[serde(default)]
    pub users: BTreeMap<String, PrincipalConfig>,
    #[serde(default)]
    pub groups: BTreeMap<String, PrincipalConfig>,
    #[serde(default)]
    pub environments: BTreeMap<String, EnvironmentConfig>,
}

/// The DNS server.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DnsConfig {
    /// Addresses to serve on, over both UDP and TCP.
    #[serde(default = "default_listen")]
    pub listen: Vec<SocketAddr>,
    /// Resolvers that allowed queries are forwarded to. At least one is required to run.
    #[serde(default)]
    pub upstream: Vec<SocketAddr>,
}

fn default_listen() -> Vec<SocketAddr> {
    vec![SocketAddr::from(([0, 0, 0, 0], 53))]
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            upstream: Vec::new(),
        }
    }
}

/// The HTTP(S) proxy.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HttpConfig {
    /// Addresses to accept proxy connections on. Empty disables the proxy.
    #[serde(default = "default_http_listen")]
    pub listen: Vec<SocketAddr>,
}

fn default_http_listen() -> Vec<SocketAddr> {
    vec![SocketAddr::from(([0, 0, 0, 0], 3128))]
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            listen: default_http_listen(),
        }
    }
}

/// Permissions of a set, listed per kind.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PermissionSetConfig {
    #[serde(default)]
    pub domains: Vec<String>,
}

/// What a user or group attaches to its environments.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PrincipalConfig {
    #[serde(default)]
    pub permission_sets: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentConfig {
    /// `user:<name>` or `group:<name>`.
    pub owner: String,
    #[serde(default)]
    pub addresses: Vec<IpNet>,
    #[serde(default)]
    pub additional_groups: Vec<String>,
}

impl Config {
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        Ok(toml::from_str(text)?)
    }

    /// Builds the policy, validating every identifier and reference.
    pub fn into_policy(self) -> Result<Policy, ConfigError> {
        let permission_sets = self
            .permission_sets
            .into_iter()
            .map(|(name, set)| permission_set(&name, set))
            .collect::<Result<Vec<_>, _>>()?;

        let mut attachments = BTreeMap::new();
        for (name, principal) in self.users {
            let id = UserId::new(&name).map_err(|e| ConfigError::UserId(name, e))?;
            attachments.insert(Principal::User(id), permission_set_ids(principal)?);
        }
        for (name, principal) in self.groups {
            let id = GroupId::new(&name).map_err(|e| ConfigError::GroupId(name, e))?;
            attachments.insert(Principal::Group(id), permission_set_ids(principal)?);
        }

        let environments = self
            .environments
            .into_iter()
            .map(|(name, env)| environment(&name, env))
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Policy::new(permission_sets, attachments, environments)?)
    }
}

fn permission_set(name: &str, set: PermissionSetConfig) -> Result<PermissionSet, ConfigError> {
    let id =
        PermissionSetId::new(name).map_err(|e| ConfigError::PermissionSetId(name.to_owned(), e))?;
    let permissions = set
        .domains
        .iter()
        .map(|entry| domain_matcher(name, entry).map(Permission::Domain))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(PermissionSet::new(id, permissions))
}

fn domain_matcher(set: &str, entry: &str) -> Result<DomainMatcher, ConfigError> {
    let domain = |value: &str| {
        DomainName::parse(value).map_err(|source| ConfigError::Domain {
            set: set.to_owned(),
            entry: entry.to_owned(),
            source,
        })
    };
    if let Some(pattern) = entry.strip_prefix(REGEX_PREFIX) {
        let regex =
            mondenkind_core::DomainRegex::new(pattern).map_err(|source| ConfigError::Regex {
                set: set.to_owned(),
                entry: entry.to_owned(),
                source,
            })?;
        Ok(DomainMatcher::Regex(regex))
    } else if let Some(suffix) = entry.strip_prefix(SUFFIX_PREFIX) {
        Ok(DomainMatcher::Suffix(domain(suffix)?))
    } else {
        Ok(DomainMatcher::Exact(domain(entry)?))
    }
}

fn permission_set_ids(principal: PrincipalConfig) -> Result<Vec<PermissionSetId>, ConfigError> {
    principal
        .permission_sets
        .into_iter()
        .map(|name| PermissionSetId::new(&name).map_err(|e| ConfigError::PermissionSetId(name, e)))
        .collect()
}

fn environment(name: &str, env: EnvironmentConfig) -> Result<IsolatedEnvironment, ConfigError> {
    let id =
        EnvironmentId::new(name).map_err(|e| ConfigError::EnvironmentId(name.to_owned(), e))?;
    let owner = principal(&env.owner).ok_or_else(|| ConfigError::Owner {
        environment: name.to_owned(),
        owner: env.owner.clone(),
    })?;
    let mut environment = IsolatedEnvironment::new(id, owner);
    environment.addresses = env.addresses.into_iter().collect();
    environment.additional_groups = env
        .additional_groups
        .into_iter()
        .map(|group| GroupId::new(&group).map_err(|e| ConfigError::GroupId(group, e)))
        .collect::<Result<_, _>>()?;
    Ok(environment)
}

/// Parses `user:<name>` or `group:<name>`, the form [`Principal`] displays as.
fn principal(value: &str) -> Option<Principal> {
    let (kind, name) = value.split_once(':')?;
    match kind {
        "user" => UserId::new(name).ok().map(Principal::User),
        "group" => GroupId::new(name).ok().map(Principal::Group),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use jiff::Timestamp;
    use mondenkind_core::{Decision, Provenance};

    use super::*;

    const EXAMPLE: &str = r#"
[dns]
listen = ["127.0.0.1:5353", "[::1]:5353"]
upstream = ["1.1.1.1:53"]

[http]
listen = ["127.0.0.1:3128"]

[permission_sets.nodejs]
domains = ["*.npmjs.org", "nodejs.org", "regex:cdn[0-9]+\\.example\\.com"]

[permission_sets.cloud]
domains = ["*.amazonaws.com"]

[users.alice]
permission_sets = ["nodejs"]

[groups.infra]
permission_sets = ["cloud"]

[environments.dev]
owner = "user:alice"
addresses = ["10.0.0.5/32", "fd00::5/128"]
additional_groups = ["infra"]

[environments.shared]
owner = "group:infra"
addresses = ["10.1.0.0/16"]
"#;

    fn policy(text: &str) -> Result<Policy, ConfigError> {
        Config::parse(text)?.into_policy()
    }

    fn name(value: &str) -> DomainName {
        DomainName::parse(value).unwrap()
    }

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    fn allowed(policy: &Policy, address: &str, domain: &str) -> Option<Provenance> {
        let env = policy.identify(ip(address))?;
        match policy.check_domain(&env.id, &name(domain), Timestamp::now()) {
            Decision::Allow(grant) => Some(grant.provenance),
            Decision::Deny(_) => None,
        }
    }

    #[test]
    fn example_builds_a_working_policy() {
        let policy = policy(EXAMPLE).unwrap();

        assert_eq!(policy.identify(ip("10.0.0.5")).unwrap().id.as_str(), "dev");
        assert_eq!(policy.identify(ip("fd00::5")).unwrap().id.as_str(), "dev");
        assert_eq!(
            policy.identify(ip("10.1.2.3")).unwrap().id.as_str(),
            "shared"
        );
        assert!(policy.identify(ip("10.0.0.6")).is_none());

        // Exact, suffix (apex and subdomain) and regex entries.
        assert!(allowed(&policy, "10.0.0.5", "nodejs.org").is_some());
        assert!(allowed(&policy, "10.0.0.5", "www.nodejs.org").is_none());
        assert!(allowed(&policy, "10.0.0.5", "npmjs.org").is_some());
        assert!(allowed(&policy, "10.0.0.5", "registry.npmjs.org").is_some());
        assert!(allowed(&policy, "10.0.0.5", "cdn7.example.com").is_some());
        assert!(allowed(&policy, "10.0.0.5", "cdn.example.com").is_none());

        // The additional group contributes, with its own provenance.
        assert_eq!(
            allowed(&policy, "10.0.0.5", "s3.amazonaws.com"),
            Some(Provenance::Static {
                permission_set: PermissionSetId::new("cloud").unwrap(),
                principal: Principal::Group(GroupId::new("infra").unwrap()),
            })
        );
        // The group environment does not get alice's set.
        assert!(allowed(&policy, "10.1.2.3", "s3.amazonaws.com").is_some());
        assert!(allowed(&policy, "10.1.2.3", "npmjs.org").is_none());
    }

    #[test]
    fn dns_section_is_parsed() {
        let config = Config::parse(EXAMPLE).unwrap();
        assert_eq!(
            config.dns,
            DnsConfig {
                listen: vec![
                    "127.0.0.1:5353".parse().unwrap(),
                    "[::1]:5353".parse().unwrap()
                ],
                upstream: vec!["1.1.1.1:53".parse().unwrap()],
            }
        );
    }

    #[test]
    fn http_section_is_parsed_and_can_be_disabled() {
        let config = Config::parse(EXAMPLE).unwrap();
        assert_eq!(config.http.listen, vec!["127.0.0.1:3128".parse().unwrap()]);
        let config = Config::parse("[http]\nlisten = []\n").unwrap();
        assert!(config.http.listen.is_empty());
    }

    #[test]
    fn empty_file_is_an_empty_policy_with_default_dns() {
        let config = Config::parse("").unwrap();
        assert_eq!(config.dns.listen, vec!["0.0.0.0:53".parse().unwrap()]);
        assert!(config.dns.upstream.is_empty());
        assert_eq!(config.http.listen, vec!["0.0.0.0:3128".parse().unwrap()]);
        let policy = config.into_policy().unwrap();
        assert!(policy.identify(ip("10.0.0.5")).is_none());
    }

    #[test]
    fn unknown_keys_are_rejected() {
        for text in [
            "[permission_sets.a]\ndomain = []",
            "[users.alice]\npermission_set = []",
            "[environments.dev]\nowner = \"user:alice\"\naddress = []",
            "[other]\n",
            "[dns]\nupstreams = []",
            "[http]\nport = 3128",
        ] {
            assert!(matches!(policy(text), Err(ConfigError::Toml(_))), "{text}");
        }
    }

    #[test]
    fn invalid_identifiers_name_their_location() {
        let error = policy("[permission_sets.\"Bad Name\"]\n").unwrap_err();
        assert!(
            matches!(error, ConfigError::PermissionSetId(ref n, _) if n == "Bad Name"),
            "{error}"
        );

        let error = policy("[users.Alice]\n").unwrap_err();
        assert!(
            matches!(error, ConfigError::UserId(ref n, _) if n == "Alice"),
            "{error}"
        );

        let error = policy("[groups.\"\"]\n").unwrap_err();
        assert!(
            matches!(error, ConfigError::GroupId(ref n, _) if n.is_empty()),
            "{error}"
        );

        let error = policy("[environments.dev_1]\nowner = \"user:alice\"\n").unwrap_err();
        assert!(
            matches!(error, ConfigError::EnvironmentId(ref n, _) if n == "dev_1"),
            "{error}"
        );

        let error =
            policy("[environments.dev]\nowner = \"user:alice\"\nadditional_groups = [\"X\"]\n")
                .unwrap_err();
        assert!(
            matches!(error, ConfigError::GroupId(ref n, _) if n == "X"),
            "{error}"
        );
    }

    #[test]
    fn invalid_domains_name_the_set_and_entry() {
        let error =
            policy("[permission_sets.a]\ndomains = [\"ok.com\", \"bad domain\"]\n").unwrap_err();
        assert!(
            matches!(error, ConfigError::Domain { ref set, ref entry, .. } if set == "a" && entry == "bad domain"),
            "{error}"
        );

        let error = policy("[permission_sets.a]\ndomains = [\"*.\"]\n").unwrap_err();
        assert!(
            matches!(error, ConfigError::Domain { ref entry, .. } if entry == "*."),
            "{error}"
        );

        let error = policy("[permission_sets.a]\ndomains = [\"regex:(\"]\n").unwrap_err();
        assert!(
            matches!(error, ConfigError::Regex { ref entry, .. } if entry == "regex:("),
            "{error}"
        );
    }

    #[test]
    fn owners_must_be_a_user_or_group() {
        for owner in ["alice", "user:", "user:Alice", "team:infra", "group"] {
            let error = policy(&format!("[environments.dev]\nowner = \"{owner}\"\n")).unwrap_err();
            assert!(
                matches!(error, ConfigError::Owner { owner: ref o, .. } if o == owner),
                "{owner}: {error}"
            );
        }
    }

    #[test]
    fn policy_validation_errors_are_passed_through() {
        let error = policy("[users.alice]\npermission_sets = [\"missing\"]\n").unwrap_err();
        assert!(matches!(error, ConfigError::Policy(_)), "{error}");

        let error = policy(
            "[environments.a]\nowner = \"user:alice\"\naddresses = [\"10.0.0.0/24\"]\n\
             [environments.b]\nowner = \"user:alice\"\naddresses = [\"10.0.0.1/32\"]\n",
        )
        .unwrap_err();
        assert!(matches!(error, ConfigError::Policy(_)), "{error}");
    }

    #[test]
    fn invalid_addresses_are_toml_errors() {
        let error =
            policy("[environments.dev]\nowner = \"user:alice\"\naddresses = [\"10.0.0.300/32\"]\n")
                .unwrap_err();
        assert!(matches!(error, ConfigError::Toml(_)), "{error}");
    }
}
