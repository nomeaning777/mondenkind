//! How secrets are defined: what each one is and where its value comes from.
//!
//! The store keeps no secret values. A definition names the file the value is read from, and
//! ProxyBox reads it when the secret is used, so that values never pass through the store or
//! the definitions file. A kind that derives values, such as a GitHub App, keeps its own
//! definition here and the file holds the material the values are derived from.

use std::path::PathBuf;

use mondenkind_core::Scope;

use crate::github::{
    GithubApp, GithubAppConfig, GithubAppError, GithubOauthApp, GithubOauthAppConfig, GithubUser,
    GithubUserConfig, ScopeError,
};
use crate::google::{
    GoogleError, GoogleOauthClient, GoogleOauthClientConfig, GoogleUser, GoogleUserConfig,
};
use crate::pagerduty::{
    PagerdutyApp, PagerdutyAppConfig, PagerdutyError, PagerdutyUser, PagerdutyUserConfig,
};
use crate::slack::{SlackError, SlackOauthApp, SlackOauthAppConfig, SlackUser, SlackUserConfig};

/// What a secret is, which tells how it is used: how it is injected into requests, the
/// environment variable it is usually handed over in, and what a scope means for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SecretKind {
    /// A value with no known shape; handed over as it is.
    Opaque,
    /// A GitHub token: a personal access token, or a token issued by a GitHub App.
    GithubToken,
    /// A GitHub App whose private key is the value's source; installation tokens are
    /// derived from it, narrowed by scope.
    GithubApp(GithubApp),
    /// A GitHub App as an OAuth client, whose client secret is the value: people sign in
    /// through it. ProxyBox's own; never lent.
    GithubOauthApp(GithubOauthApp),
    /// A person signed in to GitHub through a `github-oauth-app`, whose refresh token is the
    /// value; user tokens are derived from it, narrowed by scope. Only the sign-in makes one.
    GithubUser(GithubUser),
    /// A Google OAuth client, whose client secret is the value: people sign in to Google
    /// through it. ProxyBox's own; never lent.
    GoogleOauthClient(GoogleOauthClient),
    /// A person signed in to Google through a `google-oauth-client`, whose refresh token is
    /// the value; access tokens are made from it. Only the sign-in makes one.
    GoogleUser(GoogleUser),
    /// A PagerDuty Scoped OAuth App, whose client secret is the value: the App's own tokens
    /// are made from it, narrowed by scope, and people sign in to PagerDuty through it.
    PagerdutyApp(PagerdutyApp),
    /// A person signed in to PagerDuty through a `pagerduty-app`, whose refresh token is the
    /// value; access tokens are made from it. Only the sign-in makes one.
    PagerdutyUser(PagerdutyUser),
    /// A Slack app, whose client secret is the value: people sign in to Slack through it.
    /// ProxyBox's own; never lent.
    SlackOauthApp(SlackOauthApp),
    /// A person signed in to Slack through a `slack-oauth-app`: the value is their user
    /// token, or with token rotation the refresh token user tokens are made from. Only the
    /// sign-in makes one.
    SlackUser(SlackUser),
    /// An SSH key ProxyBox made and alone holds: the private key is the value, and never
    /// leaves; ProxyBox signs SSH logins with it. Only its public half is shown.
    SshKey(SshKey),
    /// A Kubernetes service account of the cluster ProxyBox runs in: ProxyBox asks the API
    /// server for short-lived tokens of it (TokenRequest), as its own service account, and
    /// puts them into requests. There is no value of its own; only definitions declare one.
    KubernetesServiceAccount(KubernetesServiceAccount),
}

/// A service account, by its namespace and its name.
#[derive(
    Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(deny_unknown_fields)]
pub struct KubernetesServiceAccount {
    pub namespace: String,
    pub service_account: String,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum KubernetesServiceAccountError {
    #[error("namespace {0:?} is not a namespace's name (a DNS label: a-z, 0-9 and -, 63 at most)")]
    Namespace(String),
    #[error(
        "service_account {0:?} is not a service account's name (a DNS subdomain: a-z, 0-9, - and ., 253 at most)"
    )]
    ServiceAccount(String),
}

impl KubernetesServiceAccount {
    pub fn new(
        namespace: &str,
        service_account: &str,
    ) -> Result<Self, KubernetesServiceAccountError> {
        if !is_dns_label(namespace) {
            return Err(KubernetesServiceAccountError::Namespace(
                namespace.to_owned(),
            ));
        }
        let subdomain = !service_account.is_empty()
            && service_account.len() <= 253
            && service_account.split('.').all(is_dns_label);
        if !subdomain {
            return Err(KubernetesServiceAccountError::ServiceAccount(
                service_account.to_owned(),
            ));
        }
        Ok(Self {
            namespace: namespace.to_owned(),
            service_account: service_account.to_owned(),
        })
    }
}

impl std::fmt::Display for KubernetesServiceAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.namespace, self.service_account)
    }
}

/// RFC 1123's label, as Kubernetes takes it: lowercase letters, digits and `-`, neither
/// first nor last.
fn is_dns_label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && value
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !value.starts_with('-')
        && !value.ends_with('-')
}

/// What is known of an `ssh-key` without opening it: its public half, as a line for an
/// `authorized_keys` file (`ssh-ed25519 AAAA... comment`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshKey {
    public_key: String,
}

/// An `ssh-key`'s configuration, as a row holds it.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshKeyConfig {
    pub public_key: String,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("public_key {0:?} is not one line of `ssh-ed25519 <base64> [comment]`")]
pub struct SshKeyError(String);

impl SshKey {
    pub fn new(public_key: &str) -> Result<Self, SshKeyError> {
        let mut words = public_key.split(' ');
        let well_formed = words.next() == Some("ssh-ed25519")
            && words.next().is_some_and(|blob| {
                !blob.is_empty()
                    && blob
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
            })
            && !public_key.contains(['\n', '\r']);
        if !well_formed {
            return Err(SshKeyError(public_key.to_owned()));
        }
        Ok(Self {
            public_key: public_key.to_owned(),
        })
    }

    /// The line for an `authorized_keys` file.
    pub fn public_key(&self) -> &str {
        &self.public_key
    }
}

/// The kinds, as written in definitions.
pub const KIND_NAMES: [&str; 13] = [
    "opaque",
    "github-token",
    "github-app",
    "github-oauth-app",
    "github-user",
    "google-oauth-client",
    "google-user",
    "pagerduty-app",
    "pagerduty-user",
    "slack-oauth-app",
    "slack-user",
    "ssh-key",
    "kubernetes-service-account",
];

impl SecretKind {
    /// The kind's name in definitions and rows.
    pub fn name(&self) -> &'static str {
        match self {
            SecretKind::Opaque => "opaque",
            SecretKind::GithubToken => "github-token",
            SecretKind::GithubApp(_) => "github-app",
            SecretKind::GithubOauthApp(_) => "github-oauth-app",
            SecretKind::GithubUser(_) => "github-user",
            SecretKind::GoogleOauthClient(_) => "google-oauth-client",
            SecretKind::GoogleUser(_) => "google-user",
            SecretKind::PagerdutyApp(_) => "pagerduty-app",
            SecretKind::PagerdutyUser(_) => "pagerduty-user",
            SecretKind::SlackOauthApp(_) => "slack-oauth-app",
            SecretKind::SlackUser(_) => "slack-user",
            SecretKind::SshKey(_) => "ssh-key",
            SecretKind::KubernetesServiceAccount(_) => "kubernetes-service-account",
        }
    }

    /// A kind from its name and its stored configuration (JSON; `{}` for kinds without one).
    pub fn from_parts(name: &str, config: &str) -> Result<Self, KindError> {
        let config_error = |e: serde_json::Error| KindError::Config {
            kind: name.to_owned(),
            detail: e.to_string(),
        };
        match name {
            "opaque" => Ok(SecretKind::Opaque),
            "github-token" => Ok(SecretKind::GithubToken),
            "github-app" => {
                let config: GithubAppConfig = serde_json::from_str(config).map_err(config_error)?;
                Ok(SecretKind::GithubApp(GithubApp::from_config(config)?))
            }
            "github-oauth-app" => {
                let config: GithubOauthAppConfig =
                    serde_json::from_str(config).map_err(config_error)?;
                Ok(SecretKind::GithubOauthApp(
                    GithubOauthApp::from_config(config).map_err(KindError::GithubOauthApp)?,
                ))
            }
            "github-user" => {
                let config: GithubUserConfig =
                    serde_json::from_str(config).map_err(config_error)?;
                Ok(SecretKind::GithubUser(
                    GithubUser::from_config(config).map_err(KindError::GithubUser)?,
                ))
            }
            "google-oauth-client" => {
                let config: GoogleOauthClientConfig =
                    serde_json::from_str(config).map_err(config_error)?;
                Ok(SecretKind::GoogleOauthClient(
                    GoogleOauthClient::from_config(config).map_err(KindError::GoogleOauthClient)?,
                ))
            }
            "google-user" => {
                let config: GoogleUserConfig =
                    serde_json::from_str(config).map_err(config_error)?;
                Ok(SecretKind::GoogleUser(
                    GoogleUser::from_config(config).map_err(KindError::GoogleUser)?,
                ))
            }
            "pagerduty-app" => {
                let config: PagerdutyAppConfig =
                    serde_json::from_str(config).map_err(config_error)?;
                Ok(SecretKind::PagerdutyApp(
                    PagerdutyApp::from_config(config).map_err(KindError::PagerdutyApp)?,
                ))
            }
            "pagerduty-user" => {
                let config: PagerdutyUserConfig =
                    serde_json::from_str(config).map_err(config_error)?;
                Ok(SecretKind::PagerdutyUser(
                    PagerdutyUser::from_config(config).map_err(KindError::PagerdutyUser)?,
                ))
            }
            "slack-oauth-app" => {
                let config: SlackOauthAppConfig =
                    serde_json::from_str(config).map_err(config_error)?;
                Ok(SecretKind::SlackOauthApp(
                    SlackOauthApp::from_config(config).map_err(KindError::SlackOauthApp)?,
                ))
            }
            "slack-user" => {
                let config: SlackUserConfig = serde_json::from_str(config).map_err(config_error)?;
                Ok(SecretKind::SlackUser(
                    SlackUser::from_config(config).map_err(KindError::SlackUser)?,
                ))
            }
            "ssh-key" => {
                let config: SshKeyConfig = serde_json::from_str(config).map_err(config_error)?;
                Ok(SecretKind::SshKey(SshKey::new(&config.public_key)?))
            }
            "kubernetes-service-account" => {
                let config: KubernetesServiceAccount =
                    serde_json::from_str(config).map_err(config_error)?;
                Ok(SecretKind::KubernetesServiceAccount(
                    KubernetesServiceAccount::new(&config.namespace, &config.service_account)?,
                ))
            }
            other => Err(KindError::Unknown(UnknownSecretKind(other.to_owned()))),
        }
    }

    /// The name and the configuration (JSON) a row holds.
    pub fn to_parts(&self) -> (&'static str, String) {
        let config = match self {
            SecretKind::Opaque | SecretKind::GithubToken => "{}".to_owned(),
            SecretKind::GithubApp(app) => {
                serde_json::to_string(&app.to_config()).expect("plain data")
            }
            SecretKind::GithubOauthApp(app) => {
                serde_json::to_string(&app.to_config()).expect("plain data")
            }
            SecretKind::GithubUser(user) => {
                serde_json::to_string(&user.to_config()).expect("plain data")
            }
            SecretKind::GoogleOauthClient(client) => {
                serde_json::to_string(&client.to_config()).expect("plain data")
            }
            SecretKind::GoogleUser(user) => {
                serde_json::to_string(&user.to_config()).expect("plain data")
            }
            SecretKind::PagerdutyApp(app) => {
                serde_json::to_string(&app.to_config()).expect("plain data")
            }
            SecretKind::PagerdutyUser(user) => {
                serde_json::to_string(&user.to_config()).expect("plain data")
            }
            SecretKind::SlackOauthApp(app) => {
                serde_json::to_string(&app.to_config()).expect("plain data")
            }
            SecretKind::SlackUser(user) => {
                serde_json::to_string(&user.to_config()).expect("plain data")
            }
            SecretKind::SshKey(key) => serde_json::to_string(&SshKeyConfig {
                public_key: key.public_key.clone(),
            })
            .expect("plain data"),
            SecretKind::KubernetesServiceAccount(account) => {
                serde_json::to_string(account).expect("plain data")
            }
        };
        (self.name(), config)
    }

    /// Whether `scope` fits this kind and its definition. A `github-oauth-app`, a
    /// `google-oauth-client` and a `slack-oauth-app` fit none: they are ProxyBox's own, and no
    /// set lends them.
    pub fn check_scope(&self, scope: &Scope) -> Result<(), ScopeError> {
        match self {
            SecretKind::Opaque | SecretKind::GithubToken => {
                if scope.is_empty() {
                    Ok(())
                } else {
                    Err(ScopeError::NotScopable)
                }
            }
            SecretKind::GithubApp(app) => app.narrow(scope).map(|_| ()),
            SecretKind::GithubOauthApp(_) => Err(ScopeError::NotLent),
            SecretKind::GithubUser(user) => user.narrow(scope).map(|_| ()),
            SecretKind::GoogleOauthClient(_) => Err(ScopeError::GoogleNotLent),
            // The scopes the person allowed at sign-in are the most it does; a set narrows
            // within them by its `http` and its `mcp` tools, not by a scope.
            SecretKind::GoogleUser(_) => {
                if scope.is_empty() {
                    Ok(())
                } else {
                    Err(ScopeError::NotScopable)
                }
            }
            // The App's tokens ask for the scopes the scope lists, all within the App's.
            SecretKind::PagerdutyApp(app) => app.narrow(scope).map(|_| ()),
            // What the person allowed at sign-in is the most it does, as for Google.
            SecretKind::PagerdutyUser(_) => {
                if scope.is_empty() {
                    Ok(())
                } else {
                    Err(ScopeError::NotScopable)
                }
            }
            SecretKind::SlackOauthApp(_) => Err(ScopeError::SlackNotLent),
            // The scopes the person allowed at sign-in, as for Google and PagerDuty.
            SecretKind::SlackUser(_) => {
                if scope.is_empty() {
                    Ok(())
                } else {
                    Err(ScopeError::NotScopable)
                }
            }
            // The whole key or nothing: where it logs in is the set's `ssh` to say. A service
            // account's tokens do what its RBAC lets it, and nothing narrows them here.
            SecretKind::SshKey(_) | SecretKind::KubernetesServiceAccount(_) => {
                if scope.is_empty() {
                    Ok(())
                } else {
                    Err(ScopeError::NotScopable)
                }
            }
        }
    }

    /// Whether a set may use a secret of this kind as it does: put its value into requests
    /// or variables (`as_value`), or log in over SSH with it (`for_ssh`). An SSH key only
    /// signs logins, and nothing else does.
    pub fn check_use(&self, as_value: bool, for_ssh: bool) -> Result<(), ScopeError> {
        match self {
            SecretKind::SshKey(_) if as_value => Err(ScopeError::SshOnly),
            SecretKind::SshKey(_) => Ok(()),
            _ if for_ssh => Err(ScopeError::NotAnSshKey(self.name())),
            _ => Ok(()),
        }
    }
}

/// Why a name and configuration do not make a kind.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum KindError {
    #[error("{0}")]
    Unknown(#[from] UnknownSecretKind),
    #[error("{kind} configuration: {detail}")]
    Config { kind: String, detail: String },
    #[error("github-app: {0}")]
    GithubApp(#[from] GithubAppError),
    #[error("github-oauth-app: {0}")]
    GithubOauthApp(GithubAppError),
    #[error("github-user: {0}")]
    GithubUser(GithubAppError),
    #[error("google-oauth-client: {0}")]
    GoogleOauthClient(GoogleError),
    #[error("google-user: {0}")]
    GoogleUser(GoogleError),
    #[error("pagerduty-app: {0}")]
    PagerdutyApp(PagerdutyError),
    #[error("pagerduty-user: {0}")]
    PagerdutyUser(PagerdutyError),
    #[error("slack-oauth-app: {0}")]
    SlackOauthApp(SlackError),
    #[error("slack-user: {0}")]
    SlackUser(SlackError),
    #[error("ssh-key: {0}")]
    SshKey(#[from] SshKeyError),
    #[error("kubernetes-service-account: {0}")]
    KubernetesServiceAccount(#[from] KubernetesServiceAccountError),
}

impl SecretKind {
    /// Whether only ProxyBox makes secrets of this kind: a `github-user`, a `google-user`, a
    /// `pagerduty-user` or a `slack-user` comes from a person signing in, never from a
    /// definitions file or a value someone sends.
    pub fn is_made_by_sign_in(&self) -> bool {
        matches!(
            self,
            SecretKind::GithubUser(_)
                | SecretKind::GoogleUser(_)
                | SecretKind::PagerdutyUser(_)
                | SecretKind::SlackUser(_)
        )
    }

    /// Whether only ProxyBox makes the value: an `ssh-key` is generated, so that the
    /// private key has never been anywhere else.
    pub fn is_generated(&self) -> bool {
        matches!(self, SecretKind::SshKey(_))
    }

    /// Whether only definitions declare secrets of this kind, never a person storing one: a
    /// `kubernetes-service-account` is tokens ProxyBox makes as its own service account,
    /// for whichever account the secret names, so that whoever declares one chooses whose.
    pub fn is_declared_only(&self) -> bool {
        matches!(self, SecretKind::KubernetesServiceAccount(_))
    }

    /// Whether what is handed out is a token made on demand rather than the stored value.
    pub fn is_minted(&self) -> bool {
        matches!(
            self,
            SecretKind::KubernetesServiceAccount(_)
                | SecretKind::GithubApp(_)
                | SecretKind::GithubOauthApp(_)
                | SecretKind::GithubUser(_)
                | SecretKind::GoogleOauthClient(_)
                | SecretKind::GoogleUser(_)
                | SecretKind::PagerdutyApp(_)
                | SecretKind::PagerdutyUser(_)
                | SecretKind::SlackOauthApp(_)
                | SecretKind::SlackUser(_)
        )
    }

    /// Whether a secret of this kind may be readable at all. An OAuth client's secret is
    /// ProxyBox's own, a sign-in reaches whatever its person does on GitHub, Google,
    /// PagerDuty or Slack, a PagerDuty App's tokens go only into requests, an SSH key is made so
    /// as never to leave, and a service account's tokens go only into requests: none is
    /// ever handed out.
    pub fn may_be_readable(&self) -> bool {
        !matches!(
            self,
            SecretKind::KubernetesServiceAccount(_)
                | SecretKind::GithubOauthApp(_)
                | SecretKind::GithubUser(_)
                | SecretKind::GoogleOauthClient(_)
                | SecretKind::GoogleUser(_)
                | SecretKind::PagerdutyApp(_)
                | SecretKind::PagerdutyUser(_)
                | SecretKind::SlackOauthApp(_)
                | SecretKind::SlackUser(_)
                | SecretKind::SshKey(_)
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("unknown secret kind {0:?}; known kinds: {known}", known = KIND_NAMES.join(", "))]
pub struct UnknownSecretKind(pub String);

/// Where a secret's value comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SecretSource {
    /// Nowhere of the secret's own: ProxyBox makes every value with credentials of its own,
    /// as it does a `kubernetes-service-account`'s tokens with its pod's service account.
    /// Nothing is read.
    Issued,
    /// A file on ProxyBox, read when the secret is used; surrounding whitespace is ignored.
    /// For a GitHub App, the private key in PEM.
    File(PathBuf),
    /// Stored by its owner through ProxyBox, encrypted with ProxyBox's key: the nonce and
    /// the sealed value. Never in a definitions file.
    Stored { nonce: Vec<u8>, sealed: Vec<u8> },
    /// Whoever runs ProxyBox supplies it over the admin API when ProxyBox wants it for a
    /// request. It is kept in memory, for as long as they say, and nowhere else.
    Supplied,
}

/// A secret as an administrator defines it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretSpec {
    pub kind: SecretKind,
    pub source: SecretSource,
    /// Shown to approvers and to the environment.
    pub description: String,
    /// Whether its value is handed out to environments that hold it (`mondenkind secret
    /// get` and `exec`, a set's variables). One that is not is only ever put into requests.
    pub readable: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_round_trip_through_their_parts() {
        for name in KIND_NAMES {
            let config = match name {
                "github-app" => {
                    r#"{"app_id":1,"installations":[{"id":2,"repositories":["a/*"],"permissions":{"contents":"read"}}]}"#
                }
                "github-oauth-app" => r#"{"client_id":"Iv23liExample01","host":"ghe.example.com"}"#,
                "github-user" => {
                    r#"{"app":"group:infra/login","client_id":"Iv1.x","login":"alice-gh","user_id":7}"#
                }
                "google-oauth-client" => r#"{"client_id":"1234-abcd.apps.googleusercontent.com"}"#,
                "google-user" => {
                    r#"{"client":"group:staff/google-login","client_id":"1234-abcd.apps.googleusercontent.com","sub":"1078","email":"alice@example.com","scopes":["openid","gmail.readonly"]}"#
                }
                "pagerduty-app" => {
                    r#"{"client_id":"90b153bf-cfeb-4837-8b6a-864b7ff85656","subdomain":"acme","region":"eu","scopes":["incidents.read"],"redirect_uri":"http://127.0.0.1:8765/callback"}"#
                }
                "pagerduty-user" => {
                    r#"{"app":"group:sre/pagerduty","client_id":"90b153bf-cfeb-4837-8b6a-864b7ff85656","subdomain":"acme","region":"us","account_id":"P9JEHMK","user_id":"P8OGMIK","sub":"alice@example.com","scopes":["incidents.read"]}"#
                }
                "slack-oauth-app" => {
                    r#"{"client_id":"33336676.569200954261","scopes":["search:read"],"redirect_uri":"https://example.com/slack/callback","team":"T0123ABCDE"}"#
                }
                "slack-user" => {
                    r#"{"app":"group:staff/slack-login","client_id":"33336676.569200954261","user_id":"U0123ABCDE","team_id":"T0123ABCDE","team_name":"Acme","scopes":["search:read"],"rotating":true}"#
                }
                "ssh-key" => r#"{"public_key":"ssh-ed25519 AAAAC3Nz user:alice/warpgate"}"#,
                "kubernetes-service-account" => {
                    r#"{"namespace":"agents","service_account":"alice"}"#
                }
                _ => "{}",
            };
            let kind = SecretKind::from_parts(name, config).unwrap();
            assert_eq!(kind.name(), name);
            let (again, config_again) = kind.to_parts();
            assert_eq!(again, name);
            assert_eq!(SecretKind::from_parts(again, &config_again).unwrap(), kind);
        }
        let error = SecretKind::from_parts("aws", "{}").unwrap_err();
        assert_eq!(
            error.to_string(),
            "unknown secret kind \"aws\"; known kinds: opaque, github-token, github-app, github-oauth-app, github-user, google-oauth-client, google-user, pagerduty-app, pagerduty-user, slack-oauth-app, slack-user, ssh-key, kubernetes-service-account"
        );
        assert!(matches!(
            SecretKind::from_parts("github-app", r#"{"app_id":1}"#).unwrap_err(),
            KindError::GithubApp(GithubAppError::NoInstallations)
        ));
        assert!(matches!(
            SecretKind::from_parts("github-app", "nope").unwrap_err(),
            KindError::Config { ref kind, .. } if kind == "github-app"
        ));
        assert_eq!(
            SecretKind::from_parts("github-oauth-app", r#"{"client_id":""}"#)
                .unwrap_err()
                .to_string(),
            "github-oauth-app: client_id \"\" is not a client ID; copy it from the App's settings page"
        );
        // A typo is not a server left out.
        assert!(matches!(
            SecretKind::from_parts("github-oauth-app", r#"{"client_id":"Iv1.x","hots":"ghe"}"#)
                .unwrap_err(),
            KindError::Config { ref kind, .. } if kind == "github-oauth-app"
        ));
    }

    #[test]
    fn an_oauth_app_is_never_lent() {
        let app = SecretKind::from_parts("github-oauth-app", r#"{"client_id":"Iv1.x"}"#).unwrap();
        assert_eq!(app.check_scope(&Scope::new()), Err(ScopeError::NotLent));
    }

    #[test]
    fn a_slack_app_is_never_lent_nor_handed_out_and_a_sign_in_only_made_by_signing_in() {
        let app = SecretKind::from_parts(
            "slack-oauth-app",
            r#"{"client_id":"33336676.569200954261","scopes":["search:read"],"redirect_uri":"https://example.com/slack/callback"}"#,
        )
        .unwrap();
        assert_eq!(
            app.check_scope(&Scope::new()),
            Err(ScopeError::SlackNotLent)
        );
        assert!(!app.may_be_readable());
        assert!(!app.is_made_by_sign_in());
        let user = SecretKind::from_parts(
            "slack-user",
            r#"{"app":"user:alice/slack-login","client_id":"33336676.569200954261","user_id":"U0123ABCDE","team_id":"T0123ABCDE"}"#,
        )
        .unwrap();
        assert!(user.is_made_by_sign_in());
        assert!(user.is_minted());
        assert!(!user.may_be_readable());
        assert_eq!(user.check_scope(&Scope::new()), Ok(()));
        assert_eq!(
            user.check_scope(&Scope::from([(
                "scopes".to_owned(),
                "search:read".to_owned()
            )])),
            Err(ScopeError::NotScopable)
        );
        assert_eq!(
            SecretKind::from_parts(
                "slack-oauth-app",
                r#"{"client_id":"33336676.569200954261","scopes":["search:read"]}"#
            )
            .unwrap_err()
            .to_string(),
            "slack-oauth-app: redirect_uri is needed: the redirect URL registered with the app on Slack, https://<host>/<path>"
        );
    }

    #[test]
    fn a_google_client_is_never_lent_nor_handed_out() {
        let client = SecretKind::from_parts(
            "google-oauth-client",
            r#"{"client_id":"1234-abcd.apps.googleusercontent.com"}"#,
        )
        .unwrap();
        assert_eq!(
            client.check_scope(&Scope::new()),
            Err(ScopeError::GoogleNotLent)
        );
        assert!(!client.may_be_readable());
        assert!(!client.is_made_by_sign_in());
        assert_eq!(
            SecretKind::from_parts("google-oauth-client", r#"{"client_id":"GOCSPX-x"}"#)
                .unwrap_err()
                .to_string(),
            "google-oauth-client: client_id is not a Google OAuth client ID (<number>-<letters>.apps.googleusercontent.com); copy it from the client's page in the Google Auth Platform"
        );
        // A typo is not a field left out.
        assert!(matches!(
            SecretKind::from_parts(
                "google-oauth-client",
                r#"{"client_id":"1234-abcd.apps.googleusercontent.com","hots":"x"}"#
            )
            .unwrap_err(),
            KindError::Config { ref kind, .. } if kind == "google-oauth-client"
        ));
    }

    #[test]
    fn pagerduty_apps_and_sign_ins_are_never_handed_out() {
        let app = SecretKind::from_parts(
            "pagerduty-app",
            r#"{"client_id":"c1","subdomain":"acme","scopes":["incidents.read","services.read"]}"#,
        )
        .unwrap();
        assert!(!app.may_be_readable());
        assert!(app.is_minted());
        assert!(!app.is_made_by_sign_in());
        let scope = |value: &str| Scope::from([("scopes".to_owned(), value.to_owned())]);
        assert_eq!(app.check_scope(&scope("incidents.read")), Ok(()));
        assert_eq!(
            app.check_scope(&scope("incidents.write")),
            Err(ScopeError::PagerdutyScopeOutside("incidents.write".into()))
        );
        let user = SecretKind::from_parts(
            "pagerduty-user",
            r#"{"app":"group:sre/pagerduty","client_id":"c1","subdomain":"acme","region":"us","account_id":"P1","user_id":"P2","sub":"alice@example.com"}"#,
        )
        .unwrap();
        assert!(!user.may_be_readable());
        assert!(user.is_made_by_sign_in());
        assert_eq!(user.check_scope(&Scope::new()), Ok(()));
        assert_eq!(
            user.check_scope(&scope("incidents.read")),
            Err(ScopeError::NotScopable)
        );
        for (config, says) in [
            (
                r#"{"client_id":"c1","scopes":["incidents.read"]}"#,
                "subdomain is needed",
            ),
            (
                r#"{"client_id":"c1","subdomain":"acme"}"#,
                "scopes is needed",
            ),
            (
                r#"{"client_id":"c1","subdomain":"acme","region":"jp","scopes":["incidents.read"]}"#,
                "is not us or eu",
            ),
            (
                r#"{"client_id":"c1","subdomain":"acme","scopes":["openid","incidents.read"]}"#,
                "asked for by ProxyBox itself",
            ),
            (
                r#"{"client_id":"c1","subdomain":"acme","scopes":["as_account-us.acme"]}"#,
                "asked for by ProxyBox itself",
            ),
        ] {
            let error = SecretKind::from_parts("pagerduty-app", config)
                .unwrap_err()
                .to_string();
            assert!(error.starts_with("pagerduty-app: "), "{error}");
            assert!(error.contains(says), "{config}: {error}");
        }
        // A typo is not a field left out.
        assert!(matches!(
            SecretKind::from_parts(
                "pagerduty-app",
                r#"{"client_id":"c1","subdomain":"acme","scopes":["incidents.read"],"regoin":"eu"}"#
            )
            .unwrap_err(),
            KindError::Config { ref kind, .. } if kind == "pagerduty-app"
        ));
    }

    #[test]
    fn an_ssh_key_is_never_lent_as_a_value_and_its_public_half_is_one_line() {
        let key =
            SecretKind::from_parts("ssh-key", r#"{"public_key":"ssh-ed25519 AAAA"}"#).unwrap();
        assert_eq!(key.check_scope(&Scope::new()), Ok(()));
        assert_eq!(key.check_use(true, false), Err(ScopeError::SshOnly));
        assert_eq!(key.check_use(false, true), Ok(()));
        assert_eq!(
            SecretKind::Opaque.check_use(true, true),
            Err(ScopeError::NotAnSshKey("opaque"))
        );
        assert_eq!(SecretKind::Opaque.check_use(true, false), Ok(()));
        assert!(!key.may_be_readable());
        assert!(key.is_generated());
        for bad in [
            "",
            "ssh-rsa AAAA",
            "ssh-ed25519",
            "ssh-ed25519 AA\nssh-ed25519 BB",
        ] {
            assert!(SshKey::new(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_service_account_is_declared_minted_never_handed_out_and_takes_no_scope() {
        let account = SecretKind::from_parts(
            "kubernetes-service-account",
            r#"{"namespace":"agents","service_account":"alice.reader"}"#,
        )
        .unwrap();
        assert!(account.is_minted());
        assert!(account.is_declared_only());
        assert!(!account.may_be_readable());
        assert!(!account.is_made_by_sign_in());
        assert_eq!(account.check_scope(&Scope::new()), Ok(()));
        let scope = Scope::from([("namespace".to_owned(), "other".to_owned())]);
        assert_eq!(account.check_scope(&scope), Err(ScopeError::NotScopable));
        assert_eq!(account.check_use(true, false), Ok(()));
        for (config, says) in [
            (
                r#"{"namespace":"Agents","service_account":"alice"}"#,
                "namespace \"Agents\"",
            ),
            (
                r#"{"namespace":"agents","service_account":"-alice"}"#,
                "service_account \"-alice\"",
            ),
            (
                r#"{"namespace":"","service_account":"alice"}"#,
                "namespace \"\"",
            ),
        ] {
            let error = SecretKind::from_parts("kubernetes-service-account", config)
                .unwrap_err()
                .to_string();
            assert!(error.starts_with("kubernetes-service-account: "), "{error}");
            assert!(error.contains(says), "{config}: {error}");
        }
        // A typo is not a field left out.
        assert!(matches!(
            SecretKind::from_parts(
                "kubernetes-service-account",
                r#"{"namespace":"agents","service_acount":"alice"}"#
            )
            .unwrap_err(),
            KindError::Config { ref kind, .. } if kind == "kubernetes-service-account"
        ));
    }

    #[test]
    fn plain_kinds_take_no_scope() {
        let scope = Scope::from([("repositories".to_owned(), "a/b".to_owned())]);
        assert_eq!(SecretKind::Opaque.check_scope(&Scope::new()), Ok(()));
        assert_eq!(
            SecretKind::GithubToken.check_scope(&scope),
            Err(ScopeError::NotScopable)
        );
    }
}
