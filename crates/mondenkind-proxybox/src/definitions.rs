//! The definitions file: permission sets, users, groups and environments, written by an
//! administrator and applied to the store.
//!
//! The store is the source of truth; this file is how it is edited. Applying a file replaces
//! every definition with the file's contents, so the file describes the whole desired state.
//!
//! ```toml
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

use ipnet::IpNet;
use jiff::{SignedDuration, Span};
use mondenkind_core::{
    Attachment, DomainMatcher, DomainMatcherError, EnvironmentId, GroupId, IsolatedEnvironment,
    Permission, PermissionSet, PermissionSetId, Principal, UserId,
};
use mondenkind_store::{Contacts, Definitions};
use serde::Deserialize;

use crate::duration::{DurationError, span_to_duration};

/// The channel name under which a user's Slack id is kept: the Slack channel's own name.
pub const SLACK_CHANNEL: &str = mondenkind_slack::CHANNEL_NAME;

#[derive(Debug, thiserror::Error)]
pub enum DefinitionsError {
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
    /// The definitions do not fit together: a reference to an unknown set, overlapping
    /// environment addresses, and so on.
    #[error(transparent)]
    Policy(#[from] mondenkind_core::PolicyError),
}

/// The whole definitions file.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefinitionsFile {
    #[serde(default)]
    pub permission_sets: BTreeMap<String, PermissionSetConfig>,
    #[serde(default)]
    pub users: BTreeMap<String, UserConfig>,
    #[serde(default)]
    pub groups: BTreeMap<String, GroupConfig>,
    #[serde(default)]
    pub environments: BTreeMap<String, EnvironmentConfig>,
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
pub struct GroupConfig {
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

impl DefinitionsFile {
    pub fn parse(text: &str) -> Result<Self, DefinitionsError> {
        Ok(toml::from_str(text)?)
    }

    /// The definitions, with every identifier and reference validated; the result builds a
    /// policy, so what it describes is known to fit together.
    pub fn into_definitions(self) -> Result<Definitions, DefinitionsError> {
        let permission_sets = self
            .permission_sets
            .into_iter()
            .map(|(name, set)| permission_set(&name, set))
            .collect::<Result<Vec<_>, _>>()?;

        let mut attachments = BTreeMap::new();
        let mut contacts: BTreeMap<UserId, Contacts> = BTreeMap::new();
        let mut slack_owners: BTreeMap<String, String> = BTreeMap::new();
        for (name, user) in self.users {
            let id = UserId::new(&name).map_err(|e| DefinitionsError::UserId(name.clone(), e))?;
            if let Some(slack) = user.slack {
                if let Some(first) = slack_owners.insert(slack.clone(), name.clone()) {
                    return Err(DefinitionsError::DuplicateSlackId {
                        id: slack,
                        first,
                        second: name,
                    });
                }
                contacts
                    .entry(id.clone())
                    .or_default()
                    .insert(SLACK_CHANNEL.to_owned(), slack);
            }
            attachments.insert(
                Principal::User(id),
                attachment(user.permission_sets, user.requestable_permission_sets)?,
            );
        }
        for (name, group) in self.groups {
            let id = GroupId::new(&name).map_err(|e| DefinitionsError::GroupId(name, e))?;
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

        let definitions = Definitions {
            permission_sets,
            attachments,
            environments,
            contacts,
        };
        definitions.policy()?;
        Ok(definitions)
    }
}

fn permission_set(name: &str, set: PermissionSetConfig) -> Result<PermissionSet, DefinitionsError> {
    let id = PermissionSetId::new(name)
        .map_err(|e| DefinitionsError::PermissionSetId(name.to_owned(), e))?;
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

fn domain_matcher(set: &str, entry: &str) -> Result<DomainMatcher, DefinitionsError> {
    entry.parse().map_err(|source| DefinitionsError::Domain {
        set: set.to_owned(),
        entry: entry.to_owned(),
        source,
    })
}

/// Converts a written span to a duration, naming `field` in the error.
fn duration(field: &str, span: Span) -> Result<SignedDuration, DefinitionsError> {
    span_to_duration(span).map_err(|source| DefinitionsError::Duration {
        field: field.to_owned(),
        source,
    })
}

fn attachment(
    granted: Vec<String>,
    requestable: Vec<String>,
) -> Result<Attachment, DefinitionsError> {
    Ok(Attachment {
        granted: permission_set_ids(granted)?,
        requestable: permission_set_ids(requestable)?,
    })
}

fn permission_set_ids(names: Vec<String>) -> Result<Vec<PermissionSetId>, DefinitionsError> {
    names
        .into_iter()
        .map(|name| {
            PermissionSetId::new(&name).map_err(|e| DefinitionsError::PermissionSetId(name, e))
        })
        .collect()
}

fn environment(
    name: &str,
    env: EnvironmentConfig,
) -> Result<IsolatedEnvironment, DefinitionsError> {
    let id = EnvironmentId::new(name)
        .map_err(|e| DefinitionsError::EnvironmentId(name.to_owned(), e))?;
    let owner = principal(&env.owner).ok_or_else(|| DefinitionsError::Owner {
        environment: name.to_owned(),
        owner: env.owner.clone(),
    })?;
    let mut environment = IsolatedEnvironment::new(id, owner);
    environment.addresses = env.addresses.into_iter().collect();
    environment.additional_groups = env
        .additional_groups
        .into_iter()
        .map(|group| GroupId::new(&group).map_err(|e| DefinitionsError::GroupId(group, e)))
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
    use mondenkind_core::{Decision, DomainName, Policy, Provenance};

    use super::*;

    const EXAMPLE: &str = r#"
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

    fn definitions(text: &str) -> Result<Definitions, DefinitionsError> {
        DefinitionsFile::parse(text)?.into_definitions()
    }

    fn policy(text: &str) -> Result<Policy, DefinitionsError> {
        Ok(definitions(text)?.policy()?)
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
    fn users_contacts_and_bare_users_are_kept() {
        let defs = definitions(EXAMPLE).unwrap();
        assert_eq!(
            defs.contacts,
            BTreeMap::from([(
                UserId::new("alice").unwrap(),
                Contacts::from([("slack".to_owned(), "U0ALICE".to_owned())])
            )])
        );
        assert!(
            defs.attachments
                .contains_key(&Principal::User(UserId::new("bob").unwrap()))
        );

        let error = definitions("[users.alice]\nslack = \"U1\"\n[users.bob]\nslack = \"U1\"\n")
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "users alice and bob share the Slack id \"U1\""
        );
        let error = DefinitionsFile::parse("[groups.infra]\nslack = \"U1\"\n").unwrap_err();
        assert!(error.to_string().contains("slack"), "{error}");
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
                matches!(error, DefinitionsError::Duration { .. }),
                "{bad}: {error}"
            );
        }
        assert!(matches!(
            policy(&set("soon")).unwrap_err(),
            DefinitionsError::Toml(_)
        ));
    }

    #[test]
    fn an_empty_file_is_an_empty_policy() {
        let policy = policy("").unwrap();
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
            "[dns]\nupstream = []",
        ] {
            assert!(
                matches!(policy(text), Err(DefinitionsError::Toml(_))),
                "{text}"
            );
        }
    }

    #[test]
    fn invalid_identifiers_name_their_location() {
        let error = policy("[permission_sets.\"Bad Name\"]\n").unwrap_err();
        assert!(
            matches!(error, DefinitionsError::PermissionSetId(ref n, _) if n == "Bad Name"),
            "{error}"
        );

        let error = policy("[users.Alice]\n").unwrap_err();
        assert!(
            matches!(error, DefinitionsError::UserId(ref n, _) if n == "Alice"),
            "{error}"
        );

        let error = policy("[groups.\"\"]\n").unwrap_err();
        assert!(
            matches!(error, DefinitionsError::GroupId(ref n, _) if n.is_empty()),
            "{error}"
        );

        let error = policy("[environments.dev_1]\nowner = \"user:alice\"\n").unwrap_err();
        assert!(
            matches!(error, DefinitionsError::EnvironmentId(ref n, _) if n == "dev_1"),
            "{error}"
        );

        let error =
            policy("[environments.dev]\nowner = \"user:alice\"\nadditional_groups = [\"X\"]\n")
                .unwrap_err();
        assert!(
            matches!(error, DefinitionsError::GroupId(ref n, _) if n == "X"),
            "{error}"
        );
    }

    #[test]
    fn invalid_domains_name_the_set_and_entry() {
        let error =
            policy("[permission_sets.a]\ndomains = [\"ok.com\", \"bad domain\"]\n").unwrap_err();
        assert!(
            matches!(error, DefinitionsError::Domain { ref set, ref entry, .. } if set == "a" && entry == "bad domain"),
            "{error}"
        );

        let error = policy("[permission_sets.a]\ndomains = [\"*.\"]\n").unwrap_err();
        assert!(
            matches!(error, DefinitionsError::Domain { ref entry, .. } if entry == "*."),
            "{error}"
        );

        let error = policy("[permission_sets.a]\ndomains = [\"regex:(\"]\n").unwrap_err();
        assert!(
            matches!(error, DefinitionsError::Domain { ref entry, source: DomainMatcherError::Regex(_), .. } if entry == "regex:("),
            "{error}"
        );
    }

    #[test]
    fn owners_must_be_a_user_or_group() {
        for owner in ["alice", "user:", "user:Alice", "team:infra", "group"] {
            let error = policy(&format!("[environments.dev]\nowner = \"{owner}\"\n")).unwrap_err();
            assert!(
                matches!(error, DefinitionsError::Owner { owner: ref o, .. } if o == owner),
                "{owner}: {error}"
            );
        }
    }

    #[test]
    fn policy_validation_errors_are_passed_through() {
        let error = policy("[users.alice]\npermission_sets = [\"missing\"]\n").unwrap_err();
        assert!(matches!(error, DefinitionsError::Policy(_)), "{error}");

        let error = policy(
            "[users.alice]\n\
             [environments.a]\nowner = \"user:alice\"\naddresses = [\"10.0.0.0/24\"]\n\
             [environments.b]\nowner = \"user:alice\"\naddresses = [\"10.0.0.1/32\"]\n",
        )
        .unwrap_err();
        assert!(
            matches!(
                error,
                DefinitionsError::Policy(mondenkind_core::PolicyError::OverlappingAddresses { .. })
            ),
            "{error}"
        );

        let error = policy("[environments.dev]\nowner = \"user:nobody\"\n").unwrap_err();
        assert!(
            matches!(
                error,
                DefinitionsError::Policy(mondenkind_core::PolicyError::UnknownPrincipal { .. })
            ),
            "{error}"
        );
    }

    #[test]
    fn invalid_addresses_are_toml_errors() {
        let error =
            policy("[environments.dev]\nowner = \"user:alice\"\naddresses = [\"10.0.0.300/32\"]\n")
                .unwrap_err();
        assert!(matches!(error, DefinitionsError::Toml(_)), "{error}");
    }
}
