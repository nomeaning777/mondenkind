//! Slack sign-ins.
//!
//! The `slack-oauth-app` kind: a Slack app people sign in to Slack through, so that ProxyBox
//! gets their user token (`xoxp-…`). The value is the app's client secret. It is ProxyBox's
//! own: no set lends it to an environment, and it is never handed out. Its `scopes` are user
//! scopes (`search:read`), the most a sign-in asks for; a sign-in asks for no bot scope.
//!
//! ProxyBox requires an `https://` redirect URL: Slack sends the browser back there, and the
//! person pastes the address it ended up at. The sign-in is the app's own, with the client
//! secret, without PKCE; nothing waits on the person's machine.
//!
//! The `slack-user` kind: a person signed in through such an app. The value is the user token
//! Slack gave, which lasts until it is revoked; or, where the app has token rotation turned
//! on, the refresh token ProxyBox makes user tokens from, each lasting twelve hours. Only the
//! sign-in makes one.

use mondenkind_core::SecretRef;
use serde::{Deserialize, Serialize};

/// Why a definition does not make a Slack app or sign-in.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SlackError {
    /// What was given is not said: it may be the client secret, pasted in the wrong place.
    #[error(
        "client_id is not a Slack app's client ID (digits, a dot, digits); copy it from the app's Basic Information page"
    )]
    ClientId,
    #[error(
        "scopes is needed: the user scopes people sign in for, as the app's OAuth & Permissions page lists them under User Token Scopes, such as search:read"
    )]
    NoScopes,
    #[error("scope {0:?} is not a Slack scope, such as search:read")]
    Scope(String),
    #[error(
        "redirect_uri is needed: the redirect URL registered with the app on Slack, https://<host>/<path>"
    )]
    NoRedirectUri,
    #[error(
        "redirect_uri {uri:?}: {why}; write the redirect URL registered with the app on Slack, https://<host>/<path>"
    )]
    RedirectUri { uri: String, why: String },
    #[error(
        "team {0:?} is not a workspace's ID (T…) or an organization's (E…); copy it from the workspace's address in a browser, app.slack.com/client/T…"
    )]
    Team(String),
    #[error("app {0:?} is not a secret, written owner/name")]
    SignedInThrough(String),
    #[error("{0} is empty: Slack names everyone it signs in, and where")]
    Identity(&'static str),
}

/// A Slack app people sign in through.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlackOauthApp {
    /// The client ID, `33336676.569200954261`.
    pub client_id: String,
    /// The user scopes people sign in for (`search:read`), without repeats: the most a
    /// sign-in asks for.
    pub scopes: Vec<String>,
    /// Where Slack sends people back once they sign in, as registered with the app.
    pub redirect_uri: String,
    /// The workspace (`T…`) or the organization (`E…`) people sign in to, when only one is
    /// to be: Slack is asked for it, and a sign-in elsewhere is not kept.
    pub team: Option<String>,
}

/// A `slack-oauth-app` as written in a file or stored as JSON.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlackOauthAppConfig {
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team: Option<String>,
}

impl SlackOauthApp {
    /// Checks a written definition.
    pub fn from_config(config: SlackOauthAppConfig) -> Result<Self, SlackError> {
        let client_id = parse_client_id(&config.client_id)?;
        if config.scopes.is_empty() {
            return Err(SlackError::NoScopes);
        }
        let mut scopes: Vec<String> = Vec::new();
        for written in &config.scopes {
            let scope = parse_scope(written)?;
            if !scopes.contains(&scope) {
                scopes.push(scope);
            }
        }
        let redirect_uri = parse_redirect_uri(
            config
                .redirect_uri
                .as_deref()
                .ok_or(SlackError::NoRedirectUri)?,
        )?;
        let team = config.team.as_deref().map(parse_team).transpose()?;
        Ok(Self {
            client_id,
            scopes,
            redirect_uri,
            team,
        })
    }

    pub fn to_config(&self) -> SlackOauthAppConfig {
        SlackOauthAppConfig {
            client_id: self.client_id.clone(),
            scopes: self.scopes.clone(),
            redirect_uri: Some(self.redirect_uri.clone()),
            team: self.team.clone(),
        }
    }
}

/// The `slack-user` kind: a person signed in to Slack through a `slack-oauth-app`. The value
/// is the user token Slack gave at sign-in, or with token rotation the refresh token,
/// replaced at every renewal. Only the sign-in makes one, and only for the person who signed
/// in.
///
/// The app is named by its secret, which anyone keeping it may replace, and pinned by its
/// client ID: a refresh token is sent only while the secret is still that app. A user token
/// that does not rotate needs nothing of the app's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlackUser {
    /// The `slack-oauth-app` secret signed in through.
    pub app: SecretRef,
    /// Its client ID at sign-in.
    pub client_id: String,
    /// Who signed in, as Slack names them: their member ID (`U0123ABCDE`), the workspace
    /// (`T…`) and its name, and the organization (`E…`) of an Enterprise Grid. An app
    /// installed for a whole organization signs people in to no one workspace.
    pub user_id: String,
    pub team_id: Option<String>,
    pub team_name: Option<String>,
    pub enterprise_id: Option<String>,
    /// What Slack allowed: the user token's scopes, which may hold more than was asked, as
    /// Slack adds a sign-in's scopes to those the person gave the app before.
    pub scopes: Vec<String>,
    /// Whether the value is a refresh token, the app having token rotation on: the user
    /// tokens made from it last twelve hours. Otherwise the value is the user token itself.
    pub rotating: bool,
}

/// A `slack-user` as stored as JSON.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlackUserConfig {
    pub app: String,
    pub client_id: String,
    pub user_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enterprise_id: Option<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub rotating: bool,
}

impl SlackUser {
    pub fn from_config(config: SlackUserConfig) -> Result<Self, SlackError> {
        let app = config
            .app
            .parse()
            .map_err(|_| SlackError::SignedInThrough(config.app.clone()))?;
        if config.user_id.trim().is_empty() {
            return Err(SlackError::Identity("user_id"));
        }
        let blank = |value: &Option<String>| value.as_deref().is_none_or(|v| v.trim().is_empty());
        if blank(&config.team_id) && blank(&config.enterprise_id) {
            return Err(SlackError::Identity("team_id"));
        }
        Ok(Self {
            app,
            client_id: parse_client_id(&config.client_id)?,
            user_id: config.user_id,
            team_id: config.team_id,
            team_name: config.team_name,
            enterprise_id: config.enterprise_id,
            scopes: config.scopes,
            rotating: config.rotating,
        })
    }

    pub fn to_config(&self) -> SlackUserConfig {
        SlackUserConfig {
            app: self.app.to_string(),
            client_id: self.client_id.clone(),
            user_id: self.user_id.clone(),
            team_id: self.team_id.clone(),
            team_name: self.team_name.clone(),
            enterprise_id: self.enterprise_id.clone(),
            scopes: self.scopes.clone(),
            rotating: self.rotating,
        }
    }

    /// Whether `app` is the app this person signed in through: the same client ID. A
    /// refresh token goes to no other.
    pub fn signed_in_through(&self, app: &SlackOauthApp) -> bool {
        self.client_id == app.client_id
    }

    /// Where the person signed in, for people: the workspace's name, else its ID, else the
    /// organization's.
    pub fn place(&self) -> &str {
        self.team_name
            .as_deref()
            .filter(|name| !name.trim().is_empty())
            .or(self.team_id.as_deref())
            .or(self.enterprise_id.as_deref())
            .unwrap_or("?")
    }

    /// Who signed in, for people: `U0123ABCDE on Acme`.
    pub fn who(&self) -> String {
        format!("{} on {}", self.user_id, self.place())
    }

    /// Whether this sign-in is in `team`, a workspace (`T…`) or an organization (`E…`).
    pub fn is_in(&self, team: &str) -> bool {
        self.team_id.as_deref() == Some(team) || self.enterprise_id.as_deref() == Some(team)
    }
}

fn parse_client_id(text: &str) -> Result<String, SlackError> {
    let client_id = text.trim();
    let well_formed = client_id.split_once('.').is_some_and(|(left, right)| {
        !left.is_empty()
            && !right.is_empty()
            && left.bytes().all(|b| b.is_ascii_digit())
            && right.bytes().all(|b| b.is_ascii_digit())
    });
    if !well_formed {
        return Err(SlackError::ClientId);
    }
    Ok(client_id.to_owned())
}

/// A scope as Slack names it (`search:read`, `users.profile:read`, `chat:write`).
fn parse_scope(text: &str) -> Result<String, SlackError> {
    let scope = text.trim();
    let well_formed = !scope.is_empty()
        && scope.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b':' | b'-')
        });
    if !well_formed {
        return Err(SlackError::Scope(scope.to_owned()));
    }
    Ok(scope.to_owned())
}

/// A redirect URL the person pastes from: `https://<host>/<path>`, the only kind ProxyBox
/// takes.
fn parse_redirect_uri(text: &str) -> Result<String, SlackError> {
    let uri = text.trim();
    let refused = |why: &str| SlackError::RedirectUri {
        uri: uri.to_owned(),
        why: why.to_owned(),
    };
    let Some(rest) = uri.strip_prefix("https://") else {
        return Err(refused(
            "ProxyBox requires an https:// redirect URL, from which the person pastes the address the browser ends up at; nothing waits on the person's machine",
        ));
    };
    let (host, _) = rest.split_once('/').ok_or_else(|| refused("no path"))?;
    if host.is_empty() || !uri.bytes().all(|b| b.is_ascii_graphic()) || uri.contains(['#', '@']) {
        return Err(refused(
            "not an https://<host>/<path> URL of printable ASCII, without a fragment",
        ));
    }
    Ok(uri.to_owned())
}

/// A workspace's ID (`T0123ABCDE`) or an organization's (`E0123ABCDE`).
fn parse_team(text: &str) -> Result<String, SlackError> {
    let team = text.trim();
    let well_formed = team.len() > 1
        && matches!(team.as_bytes()[0], b'T' | b'E')
        && team[1..]
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit());
    if !well_formed {
        return Err(SlackError::Team(team.to_owned()));
    }
    Ok(team.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> SlackOauthAppConfig {
        SlackOauthAppConfig {
            client_id: "33336676.569200954261".into(),
            scopes: vec!["search:read".into(), "users:read".into()],
            redirect_uri: Some("https://example.com/slack/callback".into()),
            team: None,
        }
    }

    #[test]
    fn an_app_is_its_client_the_user_scopes_and_where_people_come_back() {
        let app = SlackOauthApp::from_config(SlackOauthAppConfig {
            scopes: vec![
                " search:read".into(),
                "users.profile:read".into(),
                "search:read".into(),
            ],
            team: Some("T0123ABCDE".into()),
            ..config()
        })
        .unwrap();
        assert_eq!(app.scopes, ["search:read", "users.profile:read"]);
        assert_eq!(app.team.as_deref(), Some("T0123ABCDE"));
        assert_eq!(SlackOauthApp::from_config(app.to_config()).unwrap(), app);
        let org = SlackOauthApp::from_config(SlackOauthAppConfig {
            team: Some("E0123ABCDE".into()),
            ..config()
        })
        .unwrap();
        assert_eq!(org.team.as_deref(), Some("E0123ABCDE"));
    }

    #[test]
    fn an_app_without_scopes_or_an_https_redirect_is_refused() {
        let refused = |config: SlackOauthAppConfig| SlackOauthApp::from_config(config).unwrap_err();
        assert_eq!(
            refused(SlackOauthAppConfig {
                scopes: Vec::new(),
                ..config()
            }),
            SlackError::NoScopes
        );
        for bad in ["", "search read", "Search:read"] {
            assert_eq!(
                refused(SlackOauthAppConfig {
                    scopes: vec![bad.into()],
                    ..config()
                }),
                SlackError::Scope(bad.trim().into())
            );
        }
        assert_eq!(
            refused(SlackOauthAppConfig {
                redirect_uri: None,
                ..config()
            }),
            SlackError::NoRedirectUri
        );
        for uri in [
            "http://127.0.0.1:8765/callback",
            "http://localhost:8765/callback",
            "https://example.com",
            "https://example.com/a#b",
            "https://user@example.com/a",
        ] {
            assert!(
                matches!(
                    refused(SlackOauthAppConfig {
                        redirect_uri: Some(uri.into()),
                        ..config()
                    }),
                    SlackError::RedirectUri { .. }
                ),
                "{uri}"
            );
        }
        let loopback = refused(SlackOauthAppConfig {
            redirect_uri: Some("http://localhost:8765/callback".into()),
            ..config()
        });
        assert!(
            loopback
                .to_string()
                .contains("ProxyBox requires an https://"),
            "{loopback}"
        );
        for team in ["acme", "U0123ABCDE", "T", "t0123abcde", "T0123-ABC"] {
            assert_eq!(
                refused(SlackOauthAppConfig {
                    team: Some(team.into()),
                    ..config()
                }),
                SlackError::Team(team.into())
            );
        }
        // The client secret, pasted where the ID goes, is not repeated.
        for pasted in ["8f7d2c1e0b9a", "33336676", "33336676.", "a.1"] {
            let error = refused(SlackOauthAppConfig {
                client_id: pasted.into(),
                ..config()
            });
            assert_eq!(error, SlackError::ClientId);
            assert!(!error.to_string().contains(pasted), "{error}");
        }
    }

    fn user() -> SlackUser {
        SlackUser::from_config(SlackUserConfig {
            app: "group:staff/slack-login".into(),
            client_id: "33336676.569200954261".into(),
            user_id: "U0123ABCDE".into(),
            team_id: Some("T0123ABCDE".into()),
            team_name: Some("Acme".into()),
            enterprise_id: None,
            scopes: vec!["search:read".into()],
            rotating: false,
        })
        .unwrap()
    }

    #[test]
    fn a_user_is_who_signed_in_where_through_which_app() {
        let user = user();
        assert_eq!(SlackUser::from_config(user.to_config()).unwrap(), user);
        assert_eq!(user.who(), "U0123ABCDE on Acme");
        assert!(user.is_in("T0123ABCDE"));
        assert!(!user.is_in("T9999"));
        let app = SlackOauthApp::from_config(config()).unwrap();
        assert!(user.signed_in_through(&app));
        assert!(!user.signed_in_through(&SlackOauthApp {
            client_id: "1.2".into(),
            ..app
        }));
        // An organization-wide install names no workspace.
        let org = SlackUser {
            team_id: None,
            team_name: None,
            enterprise_id: Some("E0123ABCDE".into()),
            rotating: true,
            ..user.clone()
        };
        assert_eq!(SlackUser::from_config(org.to_config()).unwrap(), org);
        assert_eq!(org.who(), "U0123ABCDE on E0123ABCDE");
        assert!(org.is_in("E0123ABCDE"));
        assert_eq!(
            SlackUser::from_config(SlackUserConfig {
                user_id: " ".into(),
                ..user.to_config()
            })
            .unwrap_err(),
            SlackError::Identity("user_id")
        );
        assert_eq!(
            SlackUser::from_config(SlackUserConfig {
                team_id: None,
                ..user.to_config()
            })
            .unwrap_err(),
            SlackError::Identity("team_id")
        );
        assert_eq!(
            SlackUser::from_config(SlackUserConfig {
                app: "slack-login".into(),
                ..user.to_config()
            })
            .unwrap_err(),
            SlackError::SignedInThrough("slack-login".into())
        );
    }
}
