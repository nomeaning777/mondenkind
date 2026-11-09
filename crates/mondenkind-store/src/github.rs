//! The `github-app` kind: one GitHub App, installed in one or more accounts, whose private
//! key mints installation tokens narrowed to repositories and permissions.
//!
//! An installation token is good for one installation, that is one account (a user or an
//! organization). The definition lists every installation the App may be used with; which
//! one a request needs is read from the account named in its path, or taken from the
//! `default` account when the path names none (GraphQL, for one).
//!
//! A scope narrows a grant within the definition: `repositories` lists repositories or
//! `owner/*` patterns, `permissions.<name>` lowers a permission's level. A scope may not
//! name what the definition does not allow.
//!
//! An App belongs to one GitHub: github.com, or a GitHub Enterprise Server named by its
//! `host`. That decides where tokens are minted (`https://api.github.com`, or
//! `https://<host>/api/v3`) and how requests name their account.

use std::collections::BTreeMap;
use std::fmt;

use mondenkind_core::{DomainName, Scope};
use serde::{Deserialize, Serialize};

/// The GitHub an App belongs to when none is named.
pub const GITHUB_COM: &str = "github.com";

/// Permission levels GitHub knows, lowest first.
const LEVELS: [&str; 3] = ["read", "write", "admin"];

/// The scope key listing repositories, as `owner/name` or `owner/*`, comma separated.
pub const SCOPE_REPOSITORIES: &str = "repositories";
/// The prefix of scope keys lowering one permission, as in `permissions.contents`.
pub const SCOPE_PERMISSION_PREFIX: &str = "permissions.";

/// A GitHub App and its installations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GithubApp {
    pub app_id: u64,
    /// The GitHub the App belongs to: `github.com`, or a GitHub Enterprise Server's host.
    pub host: String,
    /// At least one; each in a different account.
    pub installations: Vec<Installation>,
    /// The account whose installation serves requests that name none; `None` leaves such
    /// requests without a token.
    pub default: Option<String>,
}

/// The App installed in one account: which repositories and permissions it may be used for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Installation {
    pub id: u64,
    /// All in the installation's account; `owner/*` for every repository there.
    pub repositories: Vec<RepositoryPattern>,
    /// The widest profile: permission name to level (`read`, `write`, `admin`).
    pub permissions: BTreeMap<String, String>,
}

impl Installation {
    /// The account the installation is in.
    pub fn owner(&self) -> &str {
        &self.repositories[0].owner
    }

    /// Whether `pattern` names repositories this installation may be used for.
    fn covers(&self, pattern: &RepositoryPattern) -> bool {
        self.repositories
            .iter()
            .any(|allowed| allowed.covers(pattern))
    }
}

/// `owner/name`, or `owner/*` for every repository of `owner`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepositoryPattern {
    pub owner: String,
    /// `None` is `*`.
    pub name: Option<String>,
}

impl RepositoryPattern {
    pub fn parse(text: &str) -> Result<Self, GithubAppError> {
        let (owner, name) = text
            .split_once('/')
            .ok_or_else(|| GithubAppError::Repository(text.to_owned()))?;
        let ok = |s: &str| {
            !s.is_empty()
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        };
        if !ok(owner) || !(name == "*" || ok(name)) {
            return Err(GithubAppError::Repository(text.to_owned()));
        }
        Ok(Self {
            owner: owner.to_owned(),
            name: (name != "*").then(|| name.to_owned()),
        })
    }

    /// Whether every repository `other` names is one this pattern names.
    fn covers(&self, other: &RepositoryPattern) -> bool {
        self.owner == other.owner && (self.name.is_none() || self.name == other.name)
    }
}

impl fmt::Display for RepositoryPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.owner, self.name.as_deref().unwrap_or("*"))
    }
}

/// Why a definition does not make a GitHub App.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum GithubAppError {
    #[error("at least one installation is needed")]
    NoInstallations,
    #[error("installation {0}: at least one repository is needed")]
    NoRepositories(u64),
    #[error(
        "installation {id}: repositories of one installation share one account; found {first} and {second}"
    )]
    MixedOwners {
        id: u64,
        first: String,
        second: String,
    },
    #[error("account {0} has two installations")]
    DuplicateOwner(String),
    #[error("repository {0:?} is not written owner/name or owner/*")]
    Repository(String),
    #[error("permission {permission}: level {level:?} is not one of read, write, admin")]
    Level { permission: String, level: String },
    #[error("default {0:?} is not an account of any installation")]
    UnknownDefault(String),
    #[error(
        "host {0:?} is not a host name; write a GitHub Enterprise Server's name, such as ghe.example.com"
    )]
    Host(String),
}

/// Why a scope cannot be applied to a secret.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ScopeError {
    #[error("this kind of secret takes no scope")]
    NotScopable,
    #[error("unknown scope key {0:?}")]
    UnknownKey(String),
    #[error("{0}")]
    Repository(GithubAppError),
    #[error("repository {0} is outside the installations of this App")]
    RepositoryOutside(RepositoryPattern),
    #[error(
        "repositories {first} and {second} are in different installations; one scope takes one"
    )]
    SeveralInstallations {
        first: RepositoryPattern,
        second: RepositoryPattern,
    },
    #[error("permission {0} is not in the App's profile for {1}")]
    PermissionOutside(String, String),
    #[error("permission {permission}: level {level} is above the App's {allowed} for {owner}")]
    LevelAbove {
        permission: String,
        level: String,
        allowed: String,
        owner: String,
    },
    #[error("permission {permission}: level {level:?} is not one of read, write, admin")]
    Level { permission: String, level: String },
}

/// What a scope narrows a grant to, once checked against the definition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Narrowed<'a> {
    /// The installations the scope may use: one when it names repositories, else all.
    pub installations: Vec<&'a Installation>,
    /// The repositories named, if any.
    pub repositories: Vec<RepositoryPattern>,
    /// The permissions lowered, by name.
    pub permissions: BTreeMap<String, String>,
}

/// The definition as written in a file or stored as JSON.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GithubAppConfig {
    pub app_id: u64,
    /// The GitHub Enterprise Server the App belongs to, by host name; github.com when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default)]
    pub installations: Vec<InstallationConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallationConfig {
    pub id: u64,
    #[serde(default)]
    pub repositories: Vec<String>,
    #[serde(default)]
    pub permissions: BTreeMap<String, String>,
}

fn level_index(level: &str) -> Option<usize> {
    LEVELS.iter().position(|l| *l == level)
}

impl GithubApp {
    /// Checks a written definition.
    pub fn from_config(config: GithubAppConfig) -> Result<Self, GithubAppError> {
        let host = match config.host.as_deref().map(str::trim) {
            None | Some("") => GITHUB_COM.to_owned(),
            Some(written) => DomainName::parse(written)
                .map_err(|_| GithubAppError::Host(written.to_owned()))?
                .to_string(),
        };
        if config.installations.is_empty() {
            return Err(GithubAppError::NoInstallations);
        }
        let mut installations = Vec::new();
        for entry in config.installations {
            let repositories = entry
                .repositories
                .iter()
                .map(|r| RepositoryPattern::parse(r))
                .collect::<Result<Vec<_>, _>>()?;
            let Some(first) = repositories.first() else {
                return Err(GithubAppError::NoRepositories(entry.id));
            };
            if let Some(other) = repositories.iter().find(|r| r.owner != first.owner) {
                return Err(GithubAppError::MixedOwners {
                    id: entry.id,
                    first: first.owner.clone(),
                    second: other.owner.clone(),
                });
            }
            for (permission, level) in &entry.permissions {
                if level_index(level).is_none() {
                    return Err(GithubAppError::Level {
                        permission: permission.clone(),
                        level: level.clone(),
                    });
                }
            }
            let installation = Installation {
                id: entry.id,
                repositories,
                permissions: entry.permissions,
            };
            if installations
                .iter()
                .any(|i: &Installation| i.owner() == installation.owner())
            {
                return Err(GithubAppError::DuplicateOwner(
                    installation.owner().to_owned(),
                ));
            }
            installations.push(installation);
        }
        if let Some(default) = &config.default
            && !installations.iter().any(|i| i.owner() == default)
        {
            return Err(GithubAppError::UnknownDefault(default.clone()));
        }
        Ok(Self {
            app_id: config.app_id,
            host,
            installations,
            default: config.default,
        })
    }

    pub fn to_config(&self) -> GithubAppConfig {
        GithubAppConfig {
            app_id: self.app_id,
            host: (!self.is_github_com()).then(|| self.host.clone()),
            installations: self
                .installations
                .iter()
                .map(|i| InstallationConfig {
                    id: i.id,
                    repositories: i.repositories.iter().map(ToString::to_string).collect(),
                    permissions: i.permissions.clone(),
                })
                .collect(),
            default: self.default.clone(),
        }
    }

    pub fn is_github_com(&self) -> bool {
        self.host == GITHUB_COM
    }

    /// Where the App's REST API is, without a trailing slash: tokens are minted there.
    pub fn api_base(&self) -> String {
        if self.is_github_com() {
            "https://api.github.com".to_owned()
        } else {
            format!("https://{}/api/v3", self.host)
        }
    }

    /// The account a request to `host` for `path` names, on the App's GitHub:
    /// `/repos/{owner}/…`, `/orgs/{org}/…` and `/users/{user}/…` on the API and the uploads
    /// host, `/{owner}/{repo}…` on the web and content hosts. A GitHub Enterprise Server has
    /// them under one name (`/api/v3/…`, `/api/uploads/…`, `/raw/…`, `/_codeload/…`) and,
    /// with subdomain isolation, as `api.`, `uploads.`, `raw.` and `codeload.` subdomains;
    /// both are known. Any other host names no account.
    pub fn owner_in_path<'a>(&self, host: &str, path: &'a str) -> Option<&'a str> {
        if self.is_github_com() {
            return match host {
                "api.github.com" | "uploads.github.com" => api_owner(path),
                "github.com" | "raw.githubusercontent.com" | "codeload.github.com" => {
                    content_owner(path)
                }
                _ => None,
            };
        }
        match host.strip_suffix(self.host.as_str())? {
            "" => {
                if let Some(rest) = path.strip_prefix("/api/v3") {
                    api_owner(rest)
                } else if let Some(rest) = path.strip_prefix("/api/uploads") {
                    api_owner(rest)
                } else if path.starts_with("/api/") || path == "/api" {
                    None
                } else if let Some(rest) = path.strip_prefix("/raw") {
                    content_owner(rest)
                } else if let Some(rest) = path.strip_prefix("/_codeload") {
                    content_owner(rest)
                } else {
                    content_owner(path)
                }
            }
            "api." | "uploads." => api_owner(path),
            "raw." | "codeload." => content_owner(path),
            _ => None,
        }
    }

    /// The installation in `owner`'s account.
    pub fn installation_for_owner(&self, owner: &str) -> Option<&Installation> {
        self.installations.iter().find(|i| i.owner() == owner)
    }

    /// The installation a request to `host` for `path` uses: the one of the account the path
    /// names, else the one a placeholder `hint` names, else the default; an account the App is
    /// not installed in falls through to the next. The fall-through opens nothing: any
    /// installation's token reads the public resources of other accounts and GitHub refuses
    /// it the rest, so public repositories stay readable, with an authenticated rate limit.
    pub fn installation_for_request(
        &self,
        host: &str,
        path: &str,
        hint: Option<&str>,
    ) -> Option<&Installation> {
        [
            self.owner_in_path(host, path),
            hint,
            self.default.as_deref(),
        ]
        .into_iter()
        .flatten()
        .find_map(|owner| self.installation_for_owner(owner))
    }

    /// Checks `scope` against the definition and says what it narrows a grant to.
    pub fn narrow(&self, scope: &Scope) -> Result<Narrowed<'_>, ScopeError> {
        let mut repositories = Vec::new();
        let mut permissions = BTreeMap::new();
        for (key, value) in scope {
            if key == SCOPE_REPOSITORIES {
                for item in value.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    repositories
                        .push(RepositoryPattern::parse(item).map_err(ScopeError::Repository)?);
                }
            } else if let Some(permission) = key.strip_prefix(SCOPE_PERMISSION_PREFIX) {
                if level_index(value).is_none() {
                    return Err(ScopeError::Level {
                        permission: permission.to_owned(),
                        level: value.clone(),
                    });
                }
                permissions.insert(permission.to_owned(), value.clone());
            } else {
                return Err(ScopeError::UnknownKey(key.clone()));
            }
        }
        let installations: Vec<&Installation> = if repositories.is_empty() {
            self.installations.iter().collect()
        } else {
            let mut chosen: Option<&Installation> = None;
            for pattern in &repositories {
                let installation = self
                    .installations
                    .iter()
                    .find(|i| i.covers(pattern))
                    .ok_or_else(|| ScopeError::RepositoryOutside(pattern.clone()))?;
                match chosen {
                    Some(first) if first.id != installation.id => {
                        return Err(ScopeError::SeveralInstallations {
                            first: repositories[0].clone(),
                            second: pattern.clone(),
                        });
                    }
                    _ => chosen = Some(installation),
                }
            }
            vec![chosen.expect("at least one repository")]
        };
        for installation in &installations {
            for (permission, level) in &permissions {
                let allowed = installation.permissions.get(permission).ok_or_else(|| {
                    ScopeError::PermissionOutside(
                        permission.clone(),
                        installation.owner().to_owned(),
                    )
                })?;
                if level_index(level) > level_index(allowed) {
                    return Err(ScopeError::LevelAbove {
                        permission: permission.clone(),
                        level: level.clone(),
                        allowed: allowed.clone(),
                        owner: installation.owner().to_owned(),
                    });
                }
            }
        }
        Ok(Narrowed {
            installations,
            repositories,
            permissions,
        })
    }
}

/// The account an API path names: `/repos/{owner}/…`, `/orgs/{org}/…`, `/users/{user}/…`.
fn api_owner(path: &str) -> Option<&str> {
    let mut segments = path.split('/').filter(|s| !s.is_empty());
    match segments.next()? {
        "repos" | "orgs" | "users" => segments.next(),
        _ => None,
    }
}

/// The account a web or content path names: `/{owner}/{repo}…`, two segments at least.
fn content_owner(path: &str) -> Option<&str> {
    let mut segments = path.split('/').filter(|s| !s.is_empty());
    let first = segments.next()?;
    segments.next()?;
    Some(first)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app() -> GithubApp {
        app_on(None)
    }

    fn app_on(host: Option<&str>) -> GithubApp {
        GithubApp::from_config(GithubAppConfig {
            app_id: 42,
            host: host.map(str::to_owned),
            installations: vec![
                InstallationConfig {
                    id: 1,
                    repositories: vec!["nomeaning777/*".into()],
                    permissions: BTreeMap::from([
                        ("contents".into(), "write".into()),
                        ("pull_requests".into(), "write".into()),
                    ]),
                },
                InstallationConfig {
                    id: 2,
                    repositories: vec!["acme/tot".into(), "acme/web".into()],
                    permissions: BTreeMap::from([("contents".into(), "read".into())]),
                },
            ],
            default: Some("nomeaning777".into()),
        })
        .unwrap()
    }

    fn scope(pairs: &[(&str, &str)]) -> Scope {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn definitions_are_checked() {
        let bad = |installations: Vec<InstallationConfig>, default: Option<&str>| {
            GithubApp::from_config(GithubAppConfig {
                app_id: 1,
                host: None,
                installations,
                default: default.map(str::to_owned),
            })
            .unwrap_err()
        };
        let inst = |id, repos: &[&str], perms: &[(&str, &str)]| InstallationConfig {
            id,
            repositories: repos.iter().map(|r| r.to_string()).collect(),
            permissions: perms
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        };
        assert_eq!(bad(vec![], None), GithubAppError::NoInstallations);
        assert_eq!(
            bad(vec![inst(1, &[], &[])], None),
            GithubAppError::NoRepositories(1)
        );
        assert_eq!(
            bad(vec![inst(1, &["a/x", "b/y"], &[])], None),
            GithubAppError::MixedOwners {
                id: 1,
                first: "a".into(),
                second: "b".into()
            }
        );
        assert_eq!(
            bad(vec![inst(1, &["a/*"], &[]), inst(2, &["a/x"], &[])], None),
            GithubAppError::DuplicateOwner("a".into())
        );
        assert_eq!(
            bad(vec![inst(1, &["a"], &[])], None),
            GithubAppError::Repository("a".into())
        );
        assert_eq!(
            bad(vec![inst(1, &["a/*"], &[("contents", "rw")])], None),
            GithubAppError::Level {
                permission: "contents".into(),
                level: "rw".into()
            }
        );
        assert_eq!(
            bad(vec![inst(1, &["a/*"], &[])], Some("b")),
            GithubAppError::UnknownDefault("b".into())
        );
        let app = app();
        assert_eq!(
            app.to_config().installations[1].repositories,
            ["acme/tot", "acme/web"]
        );
        assert_eq!(GithubApp::from_config(app.to_config()).unwrap(), app);
        assert_eq!(app.host, "github.com");
        assert_eq!(app.to_config().host, None);
        assert_eq!(app.api_base(), "https://api.github.com");
    }

    #[test]
    fn an_app_may_belong_to_a_github_enterprise_server() {
        let app = app_on(Some("GHE.example.com."));
        assert_eq!(app.host, "ghe.example.com");
        assert!(!app.is_github_com());
        assert_eq!(app.api_base(), "https://ghe.example.com/api/v3");
        assert_eq!(app.to_config().host.as_deref(), Some("ghe.example.com"));
        assert_eq!(GithubApp::from_config(app.to_config()).unwrap(), app);
        for bad in [
            "https://ghe.example.com",
            "ghe.example.com/api/v3",
            "ghe example",
        ] {
            let mut config = app.to_config();
            config.host = Some(bad.to_owned());
            assert_eq!(
                GithubApp::from_config(config).unwrap_err(),
                GithubAppError::Host(bad.to_owned()),
                "{bad}"
            );
        }

        let pick = |host, path| app.installation_for_request(host, path, None).map(|i| i.id);
        // Everything under the server's own name...
        assert_eq!(
            pick("ghe.example.com", "/api/v3/repos/acme/tot/pulls"),
            Some(2)
        );
        assert_eq!(
            pick("ghe.example.com", "/api/v3/orgs/acme/members"),
            Some(2)
        );
        assert_eq!(
            pick(
                "ghe.example.com",
                "/api/uploads/repos/acme/tot/releases/1/assets"
            ),
            Some(2)
        );
        assert_eq!(pick("ghe.example.com", "/acme/tot.git/info/refs"), Some(2));
        assert_eq!(pick("ghe.example.com", "/raw/acme/tot/main/x"), Some(2));
        assert_eq!(
            pick("ghe.example.com", "/_codeload/acme/tot/zip/main"),
            Some(2)
        );
        // ...and, with subdomain isolation, under its subdomains.
        assert_eq!(pick("api.ghe.example.com", "/repos/acme/tot"), Some(2));
        assert_eq!(
            pick(
                "uploads.ghe.example.com",
                "/repos/acme/tot/releases/1/assets"
            ),
            Some(2)
        );
        assert_eq!(pick("raw.ghe.example.com", "/acme/tot/main/x"), Some(2));
        assert_eq!(
            pick("codeload.ghe.example.com", "/acme/tot/zip/main"),
            Some(2)
        );
        // No account named: the default. `api` is not an account.
        assert_eq!(pick("ghe.example.com", "/api/graphql"), Some(1));
        assert_eq!(pick("ghe.example.com", "/api/v3/rate_limit"), Some(1));
        assert_eq!(pick("ghe.example.com", "/login"), Some(1));
        // Any other host names no account: the hint, then the default, decide. Where the
        // token goes is the inject rules' business.
        assert_eq!(pick("api.github.com", "/repos/acme/tot"), Some(1));
        assert_eq!(pick("notghe.example.com", "/acme/tot"), Some(1));
        assert_eq!(
            app.installation_for_request("ghcr.io", "/v2/x/y", Some("acme"))
                .map(|i| i.id),
            Some(2)
        );
        assert_eq!(
            app.owner_in_path("ghe.example.com", "/api/v3/repos/acme/tot"),
            Some("acme")
        );
        assert_eq!(app.owner_in_path("api.github.com", "/repos/acme/tot"), None);
    }

    #[test]
    fn the_installation_follows_the_account_in_the_path() {
        let app = app();
        let pick = |host, path| app.installation_for_request(host, path, None).map(|i| i.id);
        assert_eq!(pick("api.github.com", "/repos/acme/tot/pulls"), Some(2));
        assert_eq!(pick("api.github.com", "/orgs/acme/members"), Some(2));
        assert_eq!(pick("api.github.com", "/users/nomeaning777/repos"), Some(1));
        assert_eq!(pick("github.com", "/acme/tot.git/info/refs"), Some(2));
        assert_eq!(
            pick("raw.githubusercontent.com", "/nomeaning777/tot/main/x"),
            Some(1)
        );
        assert_eq!(
            pick("uploads.github.com", "/repos/acme/tot/releases/1/assets"),
            Some(2)
        );
        // No account in the path: the default.
        assert_eq!(pick("api.github.com", "/graphql"), Some(1));
        assert_eq!(pick("api.github.com", "/rate_limit"), Some(1));
        assert_eq!(pick("github.com", "/login"), Some(1));
        // An account without an installation falls back to the default.
        assert_eq!(pick("api.github.com", "/repos/stranger/x"), Some(1));
        // A placeholder's hint serves requests that name no account, or an account the App
        // is not in; a hint for an account it is not in falls back to the default too.
        let hinted = |path, hint| {
            app.installation_for_request("api.github.com", path, Some(hint))
                .map(|i| i.id)
        };
        assert_eq!(hinted("/graphql", "acme"), Some(2));
        assert_eq!(hinted("/repos/stranger/x", "acme"), Some(2));
        assert_eq!(hinted("/repos/acme/tot", "nomeaning777"), Some(2));
        assert_eq!(hinted("/graphql", "stranger"), Some(1));
        // Without a default, there is nothing to fall back to.
        let mut without_default = app.clone();
        without_default.default = None;
        for (path, hint) in [
            ("/graphql", None),
            ("/repos/stranger/x", None),
            ("/graphql", Some("stranger")),
        ] {
            assert_eq!(
                without_default
                    .installation_for_request("api.github.com", path, hint)
                    .map(|i| i.id),
                None,
                "{path} {hint:?}"
            );
        }
    }

    #[test]
    fn scopes_narrow_within_the_definition() {
        let app = app();
        let narrowed = app.narrow(&scope(&[])).unwrap();
        assert_eq!(narrowed.installations.len(), 2);
        assert!(narrowed.repositories.is_empty());

        let narrowed = app
            .narrow(&scope(&[
                ("repositories", "acme/tot, acme/web"),
                ("permissions.contents", "read"),
            ]))
            .unwrap();
        assert_eq!(narrowed.installations.len(), 1);
        assert_eq!(narrowed.installations[0].id, 2);
        assert_eq!(narrowed.repositories.len(), 2);
        assert_eq!(narrowed.permissions["contents"], "read");

        let narrowed = app
            .narrow(&scope(&[("repositories", "nomeaning777/tot")]))
            .unwrap();
        assert_eq!(narrowed.installations[0].id, 1);

        let error = |pairs| app.narrow(&scope(pairs)).unwrap_err();
        assert_eq!(
            error(&[("repositories", "stranger/x")]),
            ScopeError::RepositoryOutside(RepositoryPattern::parse("stranger/x").unwrap())
        );
        // acme/* is wider than the two repositories listed for acme.
        assert_eq!(
            error(&[("repositories", "acme/*")]),
            ScopeError::RepositoryOutside(RepositoryPattern::parse("acme/*").unwrap())
        );
        assert!(matches!(
            error(&[("repositories", "acme/tot,nomeaning777/tot")]),
            ScopeError::SeveralInstallations { .. }
        ));
        assert_eq!(
            error(&[("permissions.issues", "read")]),
            ScopeError::PermissionOutside("issues".into(), "nomeaning777".into())
        );
        assert_eq!(
            error(&[
                ("repositories", "acme/tot"),
                ("permissions.contents", "write")
            ]),
            ScopeError::LevelAbove {
                permission: "contents".into(),
                level: "write".into(),
                allowed: "read".into(),
                owner: "acme".into()
            }
        );
        // Without repositories, a permission must fit every installation.
        assert!(matches!(
            error(&[("permissions.contents", "write")]),
            ScopeError::LevelAbove { ref owner, .. } if owner == "acme"
        ));
        assert_eq!(error(&[("x", "y")]), ScopeError::UnknownKey("x".into()));
        assert!(matches!(
            error(&[("permissions.contents", "all")]),
            ScopeError::Level { .. }
        ));
    }
}
