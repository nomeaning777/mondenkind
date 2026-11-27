//! PagerDuty's Scoped OAuth Apps.
//!
//! The `pagerduty-app` kind: one App of one PagerDuty account, whose client secret is the
//! value. ProxyBox gets two kinds of token with it: the App's own (the client credentials
//! grant), for every request a set lends it to, and people's, who sign in through it (the
//! authorization code grant with PKCE). Its `scopes` are the permissions given to the App on
//! PagerDuty, the most any token of it asks for.
//!
//! The `pagerduty-user` kind: a person signed in through such an App. The value is the refresh
//! token; only the sign-in makes one.

use std::fmt;

use mondenkind_core::{LoopbackRedirect, Scope, SecretRef};
use serde::{Deserialize, Serialize};

use crate::github::ScopeError;

/// The scope key listing the permissions a set narrows the App's tokens to, comma separated.
pub const SCOPE_SCOPES: &str = "scopes";
/// What ProxyBox asks for itself, and a definition does not name: who signed in, and which
/// account an App's token is for (`as_account-<region>.<subdomain>`).
const OPENID: &str = "openid";
const AS_ACCOUNT_PREFIX: &str = "as_account-";

/// Where a PagerDuty account lives.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Region {
    #[default]
    Us,
    Eu,
}

impl Region {
    fn parse(written: Option<&str>) -> Result<Self, PagerdutyError> {
        match written.map(str::trim) {
            None | Some("us") => Ok(Region::Us),
            Some("eu") => Ok(Region::Eu),
            Some(other) => Err(PagerdutyError::Region(other.to_owned())),
        }
    }

    /// As definitions and the `as_account-` scope write it.
    pub fn name(self) -> &'static str {
        match self {
            Region::Us => "us",
            Region::Eu => "eu",
        }
    }

    /// The host of the region's REST API, where tokens are put into requests.
    pub fn api_host(self) -> &'static str {
        match self {
            Region::Us => "api.pagerduty.com",
            Region::Eu => "api.eu.pagerduty.com",
        }
    }

    /// The region's API as an ID token's `aud` names it.
    pub fn api_url(self) -> String {
        format!("https://{}", self.api_host())
    }
}

impl fmt::Display for Region {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Why a definition does not make a PagerDuty App or sign-in.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PagerdutyError {
    /// What was given is not said: it may be the client secret, pasted in the wrong place.
    #[error("client_id is not a client ID; copy it from the App's page in PagerDuty")]
    ClientId,
    #[error("subdomain is needed: the account's, as in acme for acme.pagerduty.com")]
    NoSubdomain,
    #[error("subdomain {0:?} is not an account's subdomain; write acme for acme.pagerduty.com")]
    Subdomain(String),
    #[error("region {0:?} is not us or eu")]
    Region(String),
    #[error(
        "scopes is needed: the permissions the App was given on PagerDuty, such as incidents.read"
    )]
    NoScopes,
    #[error("scope {0:?} is not one of PagerDuty's, such as incidents.read")]
    Scope(String),
    #[error(
        "scope {0:?} is asked for by ProxyBox itself (openid, and as_account-<region>.<subdomain> for the App's tokens); leave it out of scopes"
    )]
    AskedByProxyBox(String),
    #[error(
        "redirect_uri {uri:?}: {why}; write the redirect URL registered with the App: http://127.0.0.1:<port>/<path>, http://[::1]:<port>/<path>, http://localhost:<port>/<path>, or https://<host>/<path>"
    )]
    RedirectUri { uri: String, why: String },
    #[error("app {0:?} is not a secret, written owner/name")]
    SignedInThrough(String),
    #[error("{0} is empty: PagerDuty names everyone it signs in")]
    Identity(&'static str),
}

/// A PagerDuty Scoped OAuth App, of one account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PagerdutyApp {
    pub client_id: String,
    /// The account's subdomain, `acme` of acme.pagerduty.com.
    pub subdomain: String,
    pub region: Region,
    /// The permissions the App was given (`incidents.read`), without repeats: the most any
    /// token of it asks for.
    pub scopes: Vec<String>,
    /// Where PagerDuty sends people back once they sign in, as registered with the App; no
    /// sign-in goes through an App without one.
    pub redirect_uri: Option<String>,
}

/// A `pagerduty-app` as written in a file or stored as JSON.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PagerdutyAppConfig {
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub subdomain: String,
    /// `us` or `eu`; `us` when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_uri: Option<String>,
}

impl PagerdutyApp {
    /// Checks a written definition.
    pub fn from_config(config: PagerdutyAppConfig) -> Result<Self, PagerdutyError> {
        let client_id = parse_client_id(&config.client_id)?;
        let subdomain = parse_subdomain(&config.subdomain)?;
        let region = Region::parse(config.region.as_deref())?;
        if config.scopes.is_empty() {
            return Err(PagerdutyError::NoScopes);
        }
        let mut scopes: Vec<String> = Vec::new();
        for written in &config.scopes {
            let scope = parse_scope(written)?;
            if !scopes.contains(&scope) {
                scopes.push(scope);
            }
        }
        let redirect_uri = config
            .redirect_uri
            .as_deref()
            .map(parse_redirect_uri)
            .transpose()?;
        Ok(Self {
            client_id,
            subdomain,
            region,
            scopes,
            redirect_uri,
        })
    }

    pub fn to_config(&self) -> PagerdutyAppConfig {
        PagerdutyAppConfig {
            client_id: self.client_id.clone(),
            subdomain: self.subdomain.clone(),
            region: (self.region != Region::Us).then(|| self.region.name().to_owned()),
            scopes: self.scopes.clone(),
            redirect_uri: self.redirect_uri.clone(),
        }
    }

    /// The scope naming the App's account, which every App token asks for:
    /// `as_account-<region>.<subdomain>`.
    pub fn account_scope(&self) -> String {
        format!("{AS_ACCOUNT_PREFIX}{}.{}", self.region, self.subdomain)
    }

    /// The permissions a grant's `scope` narrows the App's tokens to: those `scopes` lists,
    /// all of them within the App's; all the App's without it.
    pub fn narrow(&self, scope: &Scope) -> Result<Vec<String>, ScopeError> {
        let mut narrowed: Option<Vec<String>> = None;
        for (key, value) in scope {
            if key != SCOPE_SCOPES {
                return Err(ScopeError::UnknownKey(key.clone()));
            }
            let mut listed = Vec::new();
            for item in value.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                if !self.scopes.iter().any(|allowed| allowed == item) {
                    return Err(ScopeError::PagerdutyScopeOutside(item.to_owned()));
                }
                if !listed.iter().any(|known: &String| known == item) {
                    listed.push(item.to_owned());
                }
            }
            if listed.is_empty() {
                return Err(ScopeError::PagerdutyNoScopes);
            }
            narrowed = Some(listed);
        }
        Ok(narrowed.unwrap_or_else(|| self.scopes.clone()))
    }
}

/// The `pagerduty-user` kind: a person signed in to PagerDuty through a `pagerduty-app`. The
/// value is the refresh token PagerDuty gave, replaced at every renewal; ProxyBox makes
/// access tokens from it. Only the sign-in makes one, and only for the person who signed in.
///
/// The App is named by its secret, which anyone keeping it may replace, and pinned by its
/// client ID, account and region: the person's tokens are made and sent only while the
/// secret is still that App.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PagerdutyUser {
    /// The `pagerduty-app` secret signed in through.
    pub app: SecretRef,
    /// The App's client ID, subdomain and region at sign-in.
    pub client_id: String,
    pub subdomain: String,
    pub region: Region,
    /// Who signed in, as PagerDuty's ID token says: the account and user IDs (`P9JEHMK`),
    /// and the `sub` naming them, their address.
    pub account_id: String,
    pub user_id: String,
    pub sub: String,
    /// What PagerDuty allowed at sign-in.
    pub scopes: Vec<String>,
}

/// A `pagerduty-user` as stored as JSON.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PagerdutyUserConfig {
    pub app: String,
    pub client_id: String,
    pub subdomain: String,
    pub region: String,
    pub account_id: String,
    pub user_id: String,
    pub sub: String,
    #[serde(default)]
    pub scopes: Vec<String>,
}

impl PagerdutyUser {
    pub fn from_config(config: PagerdutyUserConfig) -> Result<Self, PagerdutyError> {
        let app = config
            .app
            .parse()
            .map_err(|_| PagerdutyError::SignedInThrough(config.app.clone()))?;
        for (name, value) in [
            ("account_id", &config.account_id),
            ("user_id", &config.user_id),
            ("sub", &config.sub),
        ] {
            if value.trim().is_empty() {
                return Err(PagerdutyError::Identity(name));
            }
        }
        Ok(Self {
            app,
            client_id: parse_client_id(&config.client_id)?,
            subdomain: parse_subdomain(&config.subdomain)?,
            region: Region::parse(Some(&config.region))?,
            account_id: config.account_id,
            user_id: config.user_id,
            sub: config.sub,
            scopes: config.scopes,
        })
    }

    pub fn to_config(&self) -> PagerdutyUserConfig {
        PagerdutyUserConfig {
            app: self.app.to_string(),
            client_id: self.client_id.clone(),
            subdomain: self.subdomain.clone(),
            region: self.region.name().to_owned(),
            account_id: self.account_id.clone(),
            user_id: self.user_id.clone(),
            sub: self.sub.clone(),
            scopes: self.scopes.clone(),
        }
    }

    /// Whether `app` is the App this person signed in through: the same client ID, of the
    /// same account in the same region. Nothing of theirs goes to an App that is not.
    pub fn signed_in_through(&self, app: &PagerdutyApp) -> bool {
        self.client_id == app.client_id
            && self.subdomain == app.subdomain
            && self.region == app.region
    }

    /// Who signed in, for people: `alice@example.com on acme`.
    pub fn who(&self) -> String {
        format!("{} on {}", self.sub, self.subdomain)
    }
}

fn parse_client_id(text: &str) -> Result<String, PagerdutyError> {
    let client_id = text.trim();
    if client_id.is_empty()
        || !client_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(PagerdutyError::ClientId);
    }
    Ok(client_id.to_owned())
}

/// A subdomain as PagerDuty gives it: one DNS label, lowercase.
fn parse_subdomain(text: &str) -> Result<String, PagerdutyError> {
    let subdomain = text.trim();
    if subdomain.is_empty() {
        return Err(PagerdutyError::NoSubdomain);
    }
    let label = subdomain.len() <= 63
        && subdomain
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !subdomain.starts_with('-')
        && !subdomain.ends_with('-');
    if !label {
        return Err(PagerdutyError::Subdomain(subdomain.to_owned()));
    }
    Ok(subdomain.to_owned())
}

/// A permission as PagerDuty names it (`incidents.read`, `users:contact_methods.write`).
fn parse_scope(text: &str) -> Result<String, PagerdutyError> {
    let scope = text.trim();
    if scope == OPENID || scope.starts_with(AS_ACCOUNT_PREFIX) {
        return Err(PagerdutyError::AskedByProxyBox(scope.to_owned()));
    }
    let well_formed = !scope.is_empty()
        && scope.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b':' | b'-')
        });
    if !well_formed {
        return Err(PagerdutyError::Scope(scope.to_owned()));
    }
    Ok(scope.to_owned())
}

/// A redirect URL a CLI waits at (on the loopback), or one the person pastes from
/// (`https://`).
fn parse_redirect_uri(text: &str) -> Result<String, PagerdutyError> {
    let uri = text.trim();
    let refused = |why: String| PagerdutyError::RedirectUri {
        uri: uri.to_owned(),
        why,
    };
    match uri.strip_prefix("https://") {
        Some(rest) => {
            let (host, _) = rest
                .split_once('/')
                .ok_or_else(|| refused("no path".to_owned()))?;
            if host.is_empty()
                || !uri.bytes().all(|b| b.is_ascii_graphic())
                || uri.contains(['#', '@'])
            {
                return Err(refused(
                    "not an https://<host>/<path> URL of printable ASCII, without a fragment"
                        .to_owned(),
                ));
            }
        }
        None => {
            LoopbackRedirect::parse(uri, true).map_err(|why| refused(why.to_string()))?;
        }
    }
    Ok(uri.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> PagerdutyAppConfig {
        PagerdutyAppConfig {
            client_id: "90b153bf-cfeb-4837-8b6a-864b7ff85656".into(),
            subdomain: "acme".into(),
            region: None,
            scopes: vec!["incidents.read".into(), "services.read".into()],
            redirect_uri: Some("http://127.0.0.1:8765/callback".into()),
        }
    }

    #[test]
    fn an_app_is_an_account_its_region_and_the_permissions_it_was_given() {
        let app = PagerdutyApp::from_config(PagerdutyAppConfig {
            scopes: vec![
                " incidents.read".into(),
                "services.read".into(),
                "incidents.read".into(),
            ],
            ..config()
        })
        .unwrap();
        assert_eq!(app.region, Region::Us);
        assert_eq!(app.scopes, ["incidents.read", "services.read"]);
        assert_eq!(app.account_scope(), "as_account-us.acme");
        assert_eq!(PagerdutyApp::from_config(app.to_config()).unwrap(), app);
        let eu = PagerdutyApp::from_config(PagerdutyAppConfig {
            region: Some("eu".into()),
            redirect_uri: None,
            ..config()
        })
        .unwrap();
        assert_eq!(eu.account_scope(), "as_account-eu.acme");
        assert_eq!(eu.region.api_host(), "api.eu.pagerduty.com");
        assert_eq!(eu.region.api_url(), "https://api.eu.pagerduty.com");
        assert_eq!(eu.to_config().region.as_deref(), Some("eu"));
        for uri in [
            "http://[::1]:8765/a/b",
            "http://localhost:8765/callback",
            "https://example.com/pagerduty/callback",
        ] {
            assert!(
                PagerdutyApp::from_config(PagerdutyAppConfig {
                    redirect_uri: Some(uri.into()),
                    ..config()
                })
                .is_ok(),
                "{uri}"
            );
        }
    }

    #[test]
    fn an_app_without_an_account_or_scopes_or_with_proxyboxs_own_scopes_is_refused() {
        let refused = |config: PagerdutyAppConfig| PagerdutyApp::from_config(config).unwrap_err();
        assert_eq!(
            refused(PagerdutyAppConfig {
                subdomain: String::new(),
                ..config()
            }),
            PagerdutyError::NoSubdomain
        );
        for bad in ["acme.pagerduty.com", "Acme", "-acme", "ac me"] {
            assert_eq!(
                refused(PagerdutyAppConfig {
                    subdomain: bad.into(),
                    ..config()
                }),
                PagerdutyError::Subdomain(bad.into())
            );
        }
        assert_eq!(
            refused(PagerdutyAppConfig {
                scopes: Vec::new(),
                ..config()
            }),
            PagerdutyError::NoScopes
        );
        for region in ["US", "jp", ""] {
            assert_eq!(
                refused(PagerdutyAppConfig {
                    region: Some(region.into()),
                    ..config()
                }),
                PagerdutyError::Region(region.into())
            );
        }
        for own in ["openid", "as_account-us.acme", "as_account-eu.other"] {
            assert_eq!(
                refused(PagerdutyAppConfig {
                    scopes: vec!["incidents.read".into(), own.into()],
                    ..config()
                }),
                PagerdutyError::AskedByProxyBox(own.into())
            );
        }
        for bad in ["", "incidents read", "Incidents.read"] {
            assert_eq!(
                refused(PagerdutyAppConfig {
                    scopes: vec![bad.into()],
                    ..config()
                }),
                PagerdutyError::Scope(bad.trim().into())
            );
        }
        // The client secret, pasted where the ID goes, is not repeated.
        let pasted = refused(PagerdutyAppConfig {
            client_id: "pdus+secret/value==".into(),
            ..config()
        });
        assert_eq!(pasted, PagerdutyError::ClientId);
        assert!(!pasted.to_string().contains("secret/value"));
        for uri in [
            "http://example.com/callback",
            "http://127.0.0.1/callback",
            "https://example.com",
            "https://example.com/a#b",
            "https://user@example.com/a",
        ] {
            assert!(
                matches!(
                    refused(PagerdutyAppConfig {
                        redirect_uri: Some(uri.into()),
                        ..config()
                    }),
                    PagerdutyError::RedirectUri { .. }
                ),
                "{uri}"
            );
        }
    }

    #[test]
    fn a_scope_narrows_within_the_apps_scopes() {
        let app = PagerdutyApp::from_config(config()).unwrap();
        let scope = |value: &str| Scope::from([(SCOPE_SCOPES.to_owned(), value.to_owned())]);
        assert_eq!(
            app.narrow(&Scope::new()).unwrap(),
            ["incidents.read", "services.read"]
        );
        assert_eq!(
            app.narrow(&scope("services.read, services.read")).unwrap(),
            ["services.read"]
        );
        assert_eq!(
            app.narrow(&scope("incidents.read,incidents.write"))
                .unwrap_err(),
            ScopeError::PagerdutyScopeOutside("incidents.write".into())
        );
        assert_eq!(
            app.narrow(&scope(" , ")).unwrap_err(),
            ScopeError::PagerdutyNoScopes
        );
        assert_eq!(
            app.narrow(&Scope::from([(
                "repositories".to_owned(),
                "a/b".to_owned()
            )]))
            .unwrap_err(),
            ScopeError::UnknownKey("repositories".into())
        );
    }

    #[test]
    fn a_user_is_pinned_to_the_app_its_account_and_its_region() {
        let user = PagerdutyUser::from_config(PagerdutyUserConfig {
            app: "group:sre/pagerduty".into(),
            client_id: "90b153bf-cfeb-4837-8b6a-864b7ff85656".into(),
            subdomain: "acme".into(),
            region: "us".into(),
            account_id: "P9JEHMK".into(),
            user_id: "P8OGMIK".into(),
            sub: "alice@example.com".into(),
            scopes: vec!["incidents.read".into()],
        })
        .unwrap();
        assert_eq!(PagerdutyUser::from_config(user.to_config()).unwrap(), user);
        assert_eq!(user.who(), "alice@example.com on acme");
        let app = PagerdutyApp::from_config(config()).unwrap();
        assert!(user.signed_in_through(&app));
        for other in [
            PagerdutyApp {
                client_id: "other".into(),
                ..app.clone()
            },
            PagerdutyApp {
                subdomain: "other".into(),
                ..app.clone()
            },
            PagerdutyApp {
                region: Region::Eu,
                ..app.clone()
            },
        ] {
            assert!(!user.signed_in_through(&other), "{other:?}");
        }
        assert_eq!(
            PagerdutyUser::from_config(PagerdutyUserConfig {
                user_id: " ".into(),
                ..user.to_config()
            })
            .unwrap_err(),
            PagerdutyError::Identity("user_id")
        );
        assert_eq!(
            PagerdutyUser::from_config(PagerdutyUserConfig {
                app: "pagerduty".into(),
                ..user.to_config()
            })
            .unwrap_err(),
            PagerdutyError::SignedInThrough("pagerduty".into())
        );
    }
}
