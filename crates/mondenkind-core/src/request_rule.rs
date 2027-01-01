//! Request rules: checks that the requests to some hosts get on top of the grants, which
//! decide only whether a request may be made at all.
//!
//! A rule names hosts, the environments it is for (by their owners), and one of ProxyBox's
//! built-in inspectors, which says which methods and paths the host's API is used through and
//! what in a request's body is refused. A rule never allows anything: what no grant allows
//! stays refused, and a rule only refuses more, or, observing, notes what it would refuse.

use std::collections::BTreeSet;
use std::str::FromStr;

use crate::{DomainMatcher, DomainName, Principal, RequestRuleName};

/// What a rule does with what its inspector would refuse.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RuleMode {
    /// Nothing: the rule is kept in the definitions and does not apply.
    Off,
    /// The requests are looked into as they would be enforced, and what would be refused is
    /// recorded and let through.
    Observe,
    /// What the inspector refuses is refused.
    Enforce,
}

impl RuleMode {
    pub fn as_str(self) -> &'static str {
        match self {
            RuleMode::Off => "off",
            RuleMode::Observe => "observe",
            RuleMode::Enforce => "enforce",
        }
    }
}

impl std::fmt::Display for RuleMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why text is no rule mode, or names no inspector.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RequestRuleError {
    #[error("mode {0:?}: write \"off\", \"observe\" or \"enforce\"")]
    Mode(String),
    #[error("inspect {0:?}: ProxyBox brings \"builtin:openai\" and \"builtin:anthropic\"")]
    Inspector(String),
    #[error("hosts: name at least one host")]
    NoHosts,
    #[error("owners: an empty list is for nobody; leave owners out for every environment")]
    NoOwners,
    #[error("max_body: {0} bytes is outside {MIN_MAX_BODY} to {MAX_MAX_BODY}")]
    MaxBody(u64),
}

impl FromStr for RuleMode {
    type Err = RequestRuleError;

    fn from_str(value: &str) -> Result<Self, RequestRuleError> {
        match value {
            "off" => Ok(RuleMode::Off),
            "observe" => Ok(RuleMode::Observe),
            "enforce" => Ok(RuleMode::Enforce),
            _ => Err(RequestRuleError::Mode(value.to_owned())),
        }
    }
}

/// One of the inspectors ProxyBox brings: what it knows of a service's API, written and
/// tested with ProxyBox, and changed with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Inspector {
    /// OpenAI: its API (`api.openai.com`) and the ChatGPT backend Codex uses (`chatgpt.com`).
    OpenAi,
    /// Anthropic: the Claude API (`api.anthropic.com`), as Claude Code and the SDKs use it.
    Anthropic,
}

impl Inspector {
    pub const ALL: [Inspector; 2] = [Inspector::OpenAi, Inspector::Anthropic];

    pub fn as_str(self) -> &'static str {
        match self {
            Inspector::OpenAi => "builtin:openai",
            Inspector::Anthropic => "builtin:anthropic",
        }
    }
}

impl std::fmt::Display for Inspector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Inspector {
    type Err = RequestRuleError;

    fn from_str(value: &str) -> Result<Self, RequestRuleError> {
        Inspector::ALL
            .into_iter()
            .find(|inspector| inspector.as_str() == value)
            .ok_or_else(|| RequestRuleError::Inspector(value.to_owned()))
    }
}

/// The body a rule reads when it names no size: 32 MiB.
pub const DEFAULT_MAX_BODY: u64 = 32 * 1024 * 1024;
/// The smallest body limit a rule may name: 64 KiB. Under it, ordinary requests fail.
pub const MIN_MAX_BODY: u64 = 64 * 1024;
/// The largest body limit a rule may name: 256 MiB. Bodies are held in memory while they are
/// judged and sent on.
pub const MAX_MAX_BODY: u64 = 256 * 1024 * 1024;

/// A request rule, as the definitions give it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestRule {
    pub name: RequestRuleName,
    /// The hosts whose requests the rule looks into.
    pub hosts: Vec<DomainMatcher>,
    pub inspector: Inspector,
    pub mode: RuleMode,
    /// The owners of the environments it is for; none for every environment.
    pub owners: Option<BTreeSet<Principal>>,
    /// The largest body it reads, before and after it is decompressed, in bytes.
    pub max_body: u64,
}

impl RequestRule {
    /// A rule, its parts checked: some host, some owner when owners are named, and a body
    /// limit within bounds.
    pub fn new(
        name: RequestRuleName,
        hosts: Vec<DomainMatcher>,
        inspector: Inspector,
        mode: RuleMode,
        owners: Option<BTreeSet<Principal>>,
        max_body: u64,
    ) -> Result<Self, RequestRuleError> {
        if hosts.is_empty() {
            return Err(RequestRuleError::NoHosts);
        }
        if owners.as_ref().is_some_and(BTreeSet::is_empty) {
            return Err(RequestRuleError::NoOwners);
        }
        if !(MIN_MAX_BODY..=MAX_MAX_BODY).contains(&max_body) {
            return Err(RequestRuleError::MaxBody(max_body));
        }
        Ok(Self {
            name,
            hosts,
            inspector,
            mode,
            owners,
            max_body,
        })
    }

    /// Whether `name` is one of the rule's hosts.
    pub fn covers_host(&self, name: &DomainName) -> bool {
        self.hosts.iter().any(|host| host.matches(name))
    }

    /// Whether the rule is for the environments of `owner`.
    pub fn covers_owner(&self, owner: &Principal) -> bool {
        self.owners
            .as_ref()
            .is_none_or(|owners| owners.contains(owner))
    }

    /// Whether the rule applies to requests to `name` from an environment of `owner`: it is
    /// not off, and it covers both.
    pub fn applies(&self, owner: &Principal, name: &DomainName) -> bool {
        self.mode != RuleMode::Off && self.covers_owner(owner) && self.covers_host(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{GroupId, UserId};

    fn rule(mode: RuleMode, owners: Option<&[Principal]>) -> RequestRule {
        RequestRule::new(
            RequestRuleName::new("openai").unwrap(),
            vec![
                "api.openai.com".parse().unwrap(),
                "*.chatgpt.com".parse().unwrap(),
            ],
            Inspector::OpenAi,
            mode,
            owners.map(|owners| owners.iter().cloned().collect()),
            DEFAULT_MAX_BODY,
        )
        .unwrap()
    }

    fn alice() -> Principal {
        Principal::User(UserId::new("alice").unwrap())
    }

    fn name(value: &str) -> DomainName {
        DomainName::parse(value).unwrap()
    }

    #[test]
    fn modes_and_inspectors_are_read_as_written() {
        for mode in [RuleMode::Off, RuleMode::Observe, RuleMode::Enforce] {
            assert_eq!(mode.as_str().parse::<RuleMode>(), Ok(mode));
        }
        assert!("Enforce".parse::<RuleMode>().is_err());
        for inspector in Inspector::ALL {
            assert_eq!(inspector.as_str().parse::<Inspector>(), Ok(inspector));
        }
        assert_eq!(
            "openai".parse::<Inspector>(),
            Err(RequestRuleError::Inspector("openai".to_owned()))
        );
    }

    #[test]
    fn a_rule_applies_to_its_hosts_and_owners_unless_off() {
        let everyone = rule(RuleMode::Enforce, None);
        assert!(everyone.applies(&alice(), &name("api.openai.com")));
        assert!(everyone.applies(&alice(), &name("chatgpt.com")));
        assert!(everyone.applies(&alice(), &name("ab.chatgpt.com")));
        assert!(!everyone.applies(&alice(), &name("auth.openai.com")));

        let group = Principal::Group(GroupId::new("infra").unwrap());
        let only_group = rule(RuleMode::Observe, Some(std::slice::from_ref(&group)));
        assert!(only_group.applies(&group, &name("api.openai.com")));
        assert!(!only_group.applies(&alice(), &name("api.openai.com")));

        let off = rule(RuleMode::Off, None);
        assert!(off.covers_host(&name("api.openai.com")));
        assert!(!off.applies(&alice(), &name("api.openai.com")));
    }

    #[test]
    fn rules_need_hosts_owners_and_a_sane_limit() {
        let new = |hosts: Vec<DomainMatcher>, owners: Option<BTreeSet<Principal>>, max_body| {
            RequestRule::new(
                RequestRuleName::new("r").unwrap(),
                hosts,
                Inspector::Anthropic,
                RuleMode::Enforce,
                owners,
                max_body,
            )
        };
        let hosts = || vec!["api.anthropic.com".parse().unwrap()];
        assert_eq!(
            new(Vec::new(), None, DEFAULT_MAX_BODY),
            Err(RequestRuleError::NoHosts)
        );
        assert_eq!(
            new(hosts(), Some(BTreeSet::new()), DEFAULT_MAX_BODY),
            Err(RequestRuleError::NoOwners)
        );
        assert_eq!(
            new(hosts(), None, MIN_MAX_BODY - 1),
            Err(RequestRuleError::MaxBody(MIN_MAX_BODY - 1))
        );
        assert_eq!(
            new(hosts(), None, MAX_MAX_BODY + 1),
            Err(RequestRuleError::MaxBody(MAX_MAX_BODY + 1))
        );
        assert!(new(hosts(), None, MAX_MAX_BODY).is_ok());
    }
}
