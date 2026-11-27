//! Google sign-ins.
//!
//! The `google-oauth-client` kind: an OAuth client people sign in to Google through, so that
//! ProxyBox gets tokens acting as them. The value is the client's secret. It is ProxyBox's
//! own: no set lends it to an environment, and it is never handed out.
//!
//! The client is a Desktop app: the person's CLI takes the redirect on loopback, and
//! ProxyBox trades the code for tokens with the client secret.
//!
//! The `google-user` kind: a person signed in through such a client. The value is the
//! refresh token; only the sign-in makes one.

use mondenkind_core::SecretRef;
use serde::{Deserialize, Serialize};

/// What every Google OAuth client ID ends with.
const CLIENT_ID_SUFFIX: &str = ".apps.googleusercontent.com";

/// A Google OAuth client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoogleOauthClient {
    /// The client ID, `<number>-<letters>.apps.googleusercontent.com`.
    pub client_id: String,
}

/// A `google-oauth-client` as written in a file or stored as JSON.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoogleOauthClientConfig {
    pub client_id: String,
}

/// Why a definition does not make a Google OAuth client.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum GoogleError {
    #[error(
        "client_id is not a Google OAuth client ID (<number>-<letters>{CLIENT_ID_SUFFIX}); copy it from the client's page in the Google Auth Platform"
    )]
    /// What was given is not said: it may be the client secret, pasted in the wrong place.
    ClientId,
    #[error("client {0:?} is not a secret, written owner/name")]
    SignedInThrough(String),
    #[error("sub is empty: Google names everyone it signs in")]
    Sub,
}

impl GoogleOauthClient {
    /// Checks a written definition.
    pub fn from_config(config: GoogleOauthClientConfig) -> Result<Self, GoogleError> {
        Ok(Self {
            client_id: parse_client_id(&config.client_id)?,
        })
    }

    pub fn to_config(&self) -> GoogleOauthClientConfig {
        GoogleOauthClientConfig {
            client_id: self.client_id.clone(),
        }
    }
}

/// The `google-user` kind: a person signed in to Google through a `google-oauth-client`. The
/// value is the refresh token Google gave at sign-in; ProxyBox makes access tokens from it.
/// Only the sign-in makes one, and only for the person who signed in.
///
/// The client is named by its secret, which anyone keeping it may replace, and pinned by its
/// client ID: the person's tokens are made and sent only while the secret is still that
/// client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoogleUser {
    /// The `google-oauth-client` secret signed in through.
    pub client: SecretRef,
    /// Its client ID at sign-in.
    pub client_id: String,
    /// Who signed in, as Google names them for good (the ID token's `sub`).
    pub sub: String,
    /// Their address, if Google said it; only for people to read.
    pub email: Option<String>,
    /// What Google allowed at sign-in, the most the sign-in's tokens can do: short names
    /// (`gmail.readonly`) for Google's own scopes, as given for the others (`openid`,
    /// `https://mail.google.com/`).
    pub scopes: Vec<String>,
}

/// A `google-user` as stored as JSON.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoogleUserConfig {
    pub client: String,
    pub client_id: String,
    pub sub: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
}

impl GoogleUser {
    pub fn from_config(config: GoogleUserConfig) -> Result<Self, GoogleError> {
        let client = config
            .client
            .parse()
            .map_err(|_| GoogleError::SignedInThrough(config.client.clone()))?;
        if config.sub.trim().is_empty() {
            return Err(GoogleError::Sub);
        }
        Ok(Self {
            client,
            client_id: parse_client_id(&config.client_id)?,
            sub: config.sub,
            email: config.email,
            scopes: config.scopes,
        })
    }

    pub fn to_config(&self) -> GoogleUserConfig {
        GoogleUserConfig {
            client: self.client.to_string(),
            client_id: self.client_id.clone(),
            sub: self.sub.clone(),
            email: self.email.clone(),
            scopes: self.scopes.clone(),
        }
    }

    /// Whether `client` is the client this person signed in through: the same client ID.
    /// Nothing of theirs goes to a client that is not.
    pub fn signed_in_through(&self, client: &GoogleOauthClient) -> bool {
        self.client_id == client.client_id
    }

    /// The Cloud project the client signed in through belongs to: see [`project_of`].
    pub fn project(&self) -> &str {
        project_of(&self.client_id)
    }

    /// Whether `other` is a sign-in of the same Google account through a client of the same
    /// Cloud project. Google keeps one grant for the two together: revoking any token of it
    /// ends every token of every client of the project.
    pub fn same_grant(&self, other: &GoogleUser) -> bool {
        self.sub == other.sub && self.project() == other.project()
    }

    /// Who signed in, for people: their address, else the `sub` Google names them by.
    pub fn who(&self) -> &str {
        self.email.as_deref().unwrap_or(&self.sub)
    }
}

/// The Cloud project a client ID is of: the number it starts with
/// (`1234-abcd.apps.googleusercontent.com` is of project `1234`), as Google makes them and as
/// every client ID kept is checked to be ([`parse_client_id`]).
pub fn project_of(client_id: &str) -> &str {
    client_id
        .split_once('-')
        .map_or(client_id, |(number, _)| number)
}

/// A client ID as Google writes it, without the whitespace around it:
/// `<project number>-<letters>.apps.googleusercontent.com`, as a Desktop app's is.
fn parse_client_id(text: &str) -> Result<String, GoogleError> {
    let client_id = text.trim();
    let well_formed = client_id
        .strip_suffix(CLIENT_ID_SUFFIX)
        .and_then(|head| head.split_once('-'))
        .is_some_and(|(number, rest)| {
            !number.is_empty()
                && number.bytes().all(|b| b.is_ascii_digit())
                && !rest.is_empty()
                && rest
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        });
    if !well_formed {
        return Err(GoogleError::ClientId);
    }
    Ok(client_id.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_user_is_pinned_to_the_client_it_signed_in_through() {
        let user = GoogleUser::from_config(GoogleUserConfig {
            client: "group:staff/google-login".into(),
            client_id: "1234-abcd.apps.googleusercontent.com".into(),
            sub: "1078".into(),
            email: Some("alice@example.com".into()),
            scopes: vec!["openid".into(), "gmail.readonly".into()],
        })
        .unwrap();
        assert_eq!(GoogleUser::from_config(user.to_config()).unwrap(), user);
        assert_eq!(user.who(), "alice@example.com");
        let client = |client_id: &str| GoogleOauthClient {
            client_id: client_id.into(),
        };
        assert!(user.signed_in_through(&client("1234-abcd.apps.googleusercontent.com")));
        assert!(!user.signed_in_through(&client("5678-efgh.apps.googleusercontent.com")));

        let other = GoogleUser {
            client: "user:alice/mine".parse().unwrap(),
            email: None,
            ..user.clone()
        };
        assert!(user.same_grant(&other));
        assert_eq!(other.who(), "1078");
        assert!(!user.same_grant(&GoogleUser {
            sub: "2000".into(),
            ..other.clone()
        }));
        // Another client of the same project is the same grant; of another project, not.
        assert_eq!(user.project(), "1234");
        assert!(user.same_grant(&GoogleUser {
            client_id: "1234-other.apps.googleusercontent.com".into(),
            ..other.clone()
        }));
        assert!(!user.same_grant(&GoogleUser {
            client_id: "5678-efgh.apps.googleusercontent.com".into(),
            ..other
        }));

        let config = user.to_config();
        assert_eq!(
            GoogleUser::from_config(GoogleUserConfig {
                client: "google-login".into(),
                ..config.clone()
            })
            .unwrap_err(),
            GoogleError::SignedInThrough("google-login".into())
        );
        assert_eq!(
            GoogleUser::from_config(GoogleUserConfig {
                sub: " ".into(),
                ..config
            })
            .unwrap_err(),
            GoogleError::Sub
        );
    }

    #[test]
    fn a_client_is_a_client_id_google_wrote() {
        let config = |client_id: &str| GoogleOauthClientConfig {
            client_id: client_id.to_owned(),
        };
        let client =
            GoogleOauthClient::from_config(config(" 1234-abcd.apps.googleusercontent.com\n"))
                .unwrap();
        assert_eq!(client.client_id, "1234-abcd.apps.googleusercontent.com");
        assert_eq!(
            client.to_config(),
            config("1234-abcd.apps.googleusercontent.com")
        );
        for bad in [
            "",
            ".apps.googleusercontent.com",
            "1234-abcd",
            // The secret, pasted where the ID goes.
            "GOCSPX-abcdef",
            "1234 abcd.apps.googleusercontent.com",
            "1234/abcd.apps.googleusercontent.com",
            // Not `<project number>-<letters>`.
            "1234.apps.googleusercontent.com",
            "abcd.apps.googleusercontent.com",
            "x1-abcd.apps.googleusercontent.com",
            "-abcd.apps.googleusercontent.com",
            "1234-.apps.googleusercontent.com",
        ] {
            assert_eq!(
                GoogleOauthClient::from_config(config(bad)).unwrap_err(),
                GoogleError::ClientId,
                "{bad:?}"
            );
        }
    }
}
