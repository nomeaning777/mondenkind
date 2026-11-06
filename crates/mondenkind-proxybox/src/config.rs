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
//! [requests]
//! pending_timeout = "1h"
//! default_max_duration = "1d"
//!
//! [api]
//! listen = ["0.0.0.0:8080"]          # for environments
//! admin_listen = ["127.0.0.1:9090"]  # for approvers; no authentication yet
//!
//! [slack]                            # optional: approvals over Slack
//! bot_token_file = "/etc/mondenkind/slack-bot-token"   # xoxb-…
//! app_token_file = "/etc/mondenkind/slack-app-token"   # xapp-…, for Socket Mode
//!
//! [permission_sets.nodejs]
//! description = "npm registry and Node.js downloads"
//! domains = ["*.npmjs.org", "nodejs.org", "regex:cdn[0-9]+\\.example\\.com"]
//!
//! [permission_sets.prod]
//! description = "Production API"
//! max_request_duration = "1h"
//! domains = ["api.prod.example.com"]
//!
//! [users.alice]
//! permission_sets = ["nodejs"]
//! requestable_permission_sets = ["prod"]
//! slack = "U0ALICE"                  # requests for alice's environments are sent here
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
//!
//! Durations use units of hours and smaller, days and weeks (`"30m"`, `"1h 30m"`, `"7d"`,
//! `"2w"`); a day is always 24 hours. Months and years are not accepted.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;

use ipnet::IpNet;
use jiff::{SignedDuration, Span};
use mondenkind_core::{
    Attachment, DomainMatcher, DomainMatcherError, EnvironmentId, GroupId, IsolatedEnvironment,
    Permission, PermissionSet, PermissionSetId, Policy, Principal, RequestLimits, UserId,
};
use serde::Deserialize;

use crate::duration::{DurationError, span_to_duration};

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
        source: DomainMatcherError,
    },
    #[error("{field}: {source}")]
    Duration {
        /// Where the duration was written, such as `permission set a: max_request_duration`.
        field: String,
        #[source]
        source: DurationError,
    },
    #[error(
        "environment {environment}: owner {owner:?} must be \"user:<name>\" or \"group:<name>\""
    )]
    Owner { environment: String, owner: String },
    #[error("users {first} and {second} share the Slack id {id:?}")]
    DuplicateSlackId {
        id: String,
        first: String,
        second: String,
    },
    #[error(transparent)]
    Policy(#[from] mondenkind_core::PolicyError),
}

/// The whole configuration file.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub dns: DnsConfig,
    #[serde(default)]
    pub http: HttpConfig,
    #[serde(default)]
    pub requests: RequestsConfig,
    #[serde(default)]
    pub api: ApiConfig,
    /// Approvals over Slack; omit to run without.
    #[serde(default)]
    pub slack: Option<SlackConfig>,
    #[serde(default)]
    pub permission_sets: BTreeMap<String, PermissionSetConfig>,
    #[serde(default)]
    pub users: BTreeMap<String, UserConfig>,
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

/// The HTTP API.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ApiConfig {
    /// Addresses environments reach the API on. Empty disables it.
    #[serde(default = "default_api_listen")]
    pub listen: Vec<SocketAddr>,
    /// Addresses approvers reach the API on. There is no authentication yet, so keep these
    /// private. Empty disables it.
    #[serde(default = "default_admin_listen")]
    pub admin_listen: Vec<SocketAddr>,
}

fn default_api_listen() -> Vec<SocketAddr> {
    vec![SocketAddr::from(([0, 0, 0, 0], 8080))]
}

fn default_admin_listen() -> Vec<SocketAddr> {
    vec![SocketAddr::from(([127, 0, 0, 1], 9090))]
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            listen: default_api_listen(),
            admin_listen: default_admin_listen(),
        }
    }
}

/// The Slack app.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SlackConfig {
    /// File holding the bot token (`xoxb-…`), which posts and updates messages.
    pub bot_token_file: PathBuf,
    /// File holding the app-level token (`xapp-…`), which opens Socket Mode connections.
    pub app_token_file: PathBuf,
    /// Asks Slack to drop connections every few minutes, to exercise reconnection.
    #[serde(default)]
    pub debug_reconnects: bool,
}

/// Limits on permission requests.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestsConfig {
    /// A pending request nobody decides within this time expires.
    #[serde(default = "default_pending_timeout")]
    pub pending_timeout: Span,
    /// Longest approval of a single permission proposed by the requester. Omit to allow
    /// approvals without expiry.
    #[serde(default)]
    pub default_max_duration: Option<Span>,
}

fn default_pending_timeout() -> Span {
    Span::new().hours(1)
}

impl Default for RequestsConfig {
    fn default() -> Self {
        Self {
            pending_timeout: default_pending_timeout(),
            default_max_duration: None,
        }
    }
}

/// A permission set: its permissions listed per kind, plus what approvers need to know.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionSetConfig {
    #[serde(default)]
    pub description: String,
    /// Longest approval of a request for this set. Omit to allow approvals without expiry.
    #[serde(default)]
    pub max_request_duration: Option<Span>,
    #[serde(default)]
    pub domains: Vec<String>,
}

/// A user: what they attach to their environments, and where to reach them.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UserConfig {
    /// Granted without asking.
    #[serde(default)]
    pub permission_sets: Vec<String>,
    /// Obtainable through an approved request.
    #[serde(default)]
    pub requestable_permission_sets: Vec<String>,
    /// The user's Slack id (`U…`): who they are when they click, and where their requests go.
    #[serde(default)]
    pub slack: Option<String>,
}

/// What a group attaches to its environments.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PrincipalConfig {
    /// Granted without asking.
    #[serde(default)]
    pub permission_sets: Vec<String>,
    /// Obtainable through an approved request.
    #[serde(default)]
    pub requestable_permission_sets: Vec<String>,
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

    /// Each user's Slack id, checked to be unique.
    pub fn slack_users(&self) -> Result<BTreeMap<UserId, String>, ConfigError> {
        let mut users = BTreeMap::new();
        let mut owners: BTreeMap<&str, &str> = BTreeMap::new();
        for (name, user) in &self.users {
            let Some(slack) = &user.slack else {
                continue;
            };
            if let Some(first) = owners.insert(slack, name) {
                return Err(ConfigError::DuplicateSlackId {
                    id: slack.clone(),
                    first: first.to_owned(),
                    second: name.clone(),
                });
            }
            let id = UserId::new(name).map_err(|e| ConfigError::UserId(name.clone(), e))?;
            users.insert(id, slack.clone());
        }
        Ok(users)
    }

    /// Builds the policy, validating every identifier and reference.
    pub fn into_policy(self) -> Result<Policy, ConfigError> {
        let permission_sets = self
            .permission_sets
            .into_iter()
            .map(|(name, set)| permission_set(&name, set))
            .collect::<Result<Vec<_>, _>>()?;

        let mut attachments = BTreeMap::new();
        for (name, user) in self.users {
            let id = UserId::new(&name).map_err(|e| ConfigError::UserId(name, e))?;
            attachments.insert(
                Principal::User(id),
                attachment(user.permission_sets, user.requestable_permission_sets)?,
            );
        }
        for (name, group) in self.groups {
            let id = GroupId::new(&name).map_err(|e| ConfigError::GroupId(name, e))?;
            attachments.insert(
                Principal::Group(id),
                attachment(group.permission_sets, group.requestable_permission_sets)?,
            );
        }

        let environments = self
            .environments
            .into_iter()
            .map(|(name, env)| environment(&name, env))
            .collect::<Result<Vec<_>, _>>()?;

        let limits = RequestLimits {
            pending_timeout: duration("requests: pending_timeout", self.requests.pending_timeout)?,
            default_max_duration: self
                .requests
                .default_max_duration
                .map(|span| duration("requests: default_max_duration", span))
                .transpose()?,
        };

        let mut policy = Policy::new(permission_sets, attachments, environments)?;
        policy.set_request_limits(limits);
        Ok(policy)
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
    let mut permission_set = PermissionSet::new(id, permissions);
    permission_set.description = set.description;
    permission_set.max_request_duration = set
        .max_request_duration
        .map(|span| {
            duration(
                &format!("permission set {name}: max_request_duration"),
                span,
            )
        })
        .transpose()?;
    Ok(permission_set)
}

fn domain_matcher(set: &str, entry: &str) -> Result<DomainMatcher, ConfigError> {
    entry.parse().map_err(|source| ConfigError::Domain {
        set: set.to_owned(),
        entry: entry.to_owned(),
        source,
    })
}

/// Converts a configured span to a duration, naming `field` in the error.
fn duration(field: &str, span: Span) -> Result<SignedDuration, ConfigError> {
    span_to_duration(span).map_err(|source| ConfigError::Duration {
        field: field.to_owned(),
        source,
    })
}

fn attachment(granted: Vec<String>, requestable: Vec<String>) -> Result<Attachment, ConfigError> {
    Ok(Attachment {
        granted: permission_set_ids(granted)?,
        requestable: permission_set_ids(requestable)?,
    })
}

fn permission_set_ids(names: Vec<String>) -> Result<Vec<PermissionSetId>, ConfigError> {
    names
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
    use mondenkind_core::{Decision, DomainName, Provenance};

    use super::*;

    const EXAMPLE: &str = r#"
[dns]
listen = ["127.0.0.1:5353", "[::1]:5353"]
upstream = ["1.1.1.1:53"]

[http]
listen = ["127.0.0.1:3128"]

[requests]
pending_timeout = "30m"
default_max_duration = "1d"

[api]
listen = ["127.0.0.1:8080"]
admin_listen = []

[slack]
bot_token_file = "/run/secrets/slack-bot"
app_token_file = "/run/secrets/slack-app"

[permission_sets.nodejs]
description = "npm registry"
domains = ["*.npmjs.org", "nodejs.org", "regex:cdn[0-9]+\\.example\\.com"]

[permission_sets.cloud]
domains = ["*.amazonaws.com"]

[permission_sets.prod]
max_request_duration = "1h 30m"
domains = ["api.prod.example.com"]

[users.alice]
permission_sets = ["nodejs"]
requestable_permission_sets = ["prod"]
slack = "U0ALICE"

[users.bob]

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

    fn policy_from(text: &str) -> Result<Policy, ConfigError> {
        policy(text)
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
    fn slack_section_and_user_ids_are_read() {
        let config = Config::parse(EXAMPLE).unwrap();
        assert_eq!(
            config.slack,
            Some(SlackConfig {
                bot_token_file: "/run/secrets/slack-bot".into(),
                app_token_file: "/run/secrets/slack-app".into(),
                debug_reconnects: false,
            })
        );
        assert_eq!(
            config.slack_users().unwrap(),
            BTreeMap::from([(UserId::new("alice").unwrap(), "U0ALICE".to_owned())])
        );

        let config = Config::parse("").unwrap();
        assert!(config.slack.is_none());
        assert!(config.slack_users().unwrap().is_empty());

        let config =
            Config::parse("[users.alice]\nslack = \"U1\"\n[users.bob]\nslack = \"U1\"\n").unwrap();
        let error = config.slack_users().unwrap_err();
        assert_eq!(
            error.to_string(),
            "users alice and bob share the Slack id \"U1\""
        );

        let error = Config::parse("[groups.infra]\nslack = \"U1\"\n").unwrap_err();
        assert!(error.to_string().contains("slack"), "{error}");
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
    fn set_metadata_and_requestable_sets_are_kept() {
        let policy = policy(EXAMPLE).unwrap();
        let nodejs = policy
            .permission_set(&PermissionSetId::new("nodejs").unwrap())
            .unwrap();
        assert_eq!(nodejs.description, "npm registry");
        assert_eq!(nodejs.max_request_duration, None);
        let prod = policy
            .permission_set(&PermissionSetId::new("prod").unwrap())
            .unwrap();
        assert_eq!(
            prod.max_request_duration,
            Some(SignedDuration::from_mins(90))
        );

        // Requestable, not granted.
        assert!(allowed(&policy, "10.0.0.5", "api.prod.example.com").is_none());
        let dev = policy.identify(ip("10.0.0.5")).unwrap();
        let requestable: Vec<_> = policy
            .requestable_sets(dev)
            .map(|s| s.id.as_str())
            .collect();
        assert_eq!(requestable, vec!["prod"]);
    }

    #[test]
    fn durations_accept_days_and_reject_calendar_units_and_non_positive_values() {
        let set = |d: &str| format!("[permission_sets.a]\nmax_request_duration = \"{d}\"\n");
        let max = |d: &str| {
            policy(&set(d))
                .unwrap()
                .permission_set(&PermissionSetId::new("a").unwrap())
                .unwrap()
                .max_request_duration
        };
        assert_eq!(max("7d"), Some(SignedDuration::from_hours(7 * 24)));
        assert_eq!(max("2w"), Some(SignedDuration::from_hours(14 * 24)));
        assert_eq!(max("30m"), Some(SignedDuration::from_mins(30)));
        for bad in ["1mo", "1y", "0s", "-1h"] {
            let error = policy(&set(bad)).unwrap_err();
            assert!(
                matches!(error, ConfigError::Duration { .. }),
                "{bad}: {error}"
            );
        }
        assert!(matches!(
            policy(&set("soon")).unwrap_err(),
            ConfigError::Toml(_)
        ));
    }

    #[test]
    fn api_section_is_parsed_with_defaults() {
        let config = Config::parse(EXAMPLE).unwrap();
        assert_eq!(config.api.listen, vec!["127.0.0.1:8080".parse().unwrap()]);
        assert!(config.api.admin_listen.is_empty());
        let config = Config::parse("").unwrap();
        assert_eq!(config.api.listen, vec!["0.0.0.0:8080".parse().unwrap()]);
        assert_eq!(
            config.api.admin_listen,
            vec!["127.0.0.1:9090".parse().unwrap()]
        );
    }

    #[test]
    fn request_limits_are_read_with_defaults() {
        let configured = policy(EXAMPLE).unwrap();
        assert_eq!(
            configured.request_limits(),
            RequestLimits {
                pending_timeout: SignedDuration::from_mins(30),
                default_max_duration: Some(SignedDuration::from_hours(24)),
            }
        );

        let defaults = policy("").unwrap();
        assert_eq!(defaults.request_limits(), RequestLimits::default());

        let error = policy_from("[requests]\npending_timeout = \"1mo\"\n").unwrap_err();
        assert!(
            matches!(error, ConfigError::Duration { ref field, .. } if field == "requests: pending_timeout"),
            "{error}"
        );
        let error = policy_from("[requests]\ndefault_max_duration = \"0s\"\n").unwrap_err();
        assert!(matches!(error, ConfigError::Duration { .. }), "{error}");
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
            "[permission_sets.a]\nmax_duration = \"1h\"",
            "[environments.dev]\nowner = \"user:alice\"\naddress = []",
            "[other]\n",
            "[dns]\nupstreams = []",
            "[http]\nport = 3128",
            "[requests]\ntimeout = \"1h\"",
            "[api]\nadmin = []",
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
            matches!(error, ConfigError::Domain { ref entry, source: DomainMatcherError::Regex(_), .. } if entry == "regex:("),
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
