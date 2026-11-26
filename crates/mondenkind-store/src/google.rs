//! The `google-oauth-client` kind: an OAuth client people sign in to Google through, so that
//! ProxyBox gets tokens acting as them. The value is the client's secret. It is ProxyBox's
//! own: no set lends it to an environment, and it is never handed out.
//!
//! The client is a Desktop app: the person's CLI takes the redirect on loopback, and
//! ProxyBox trades the code for tokens with the client secret.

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

/// A client ID as Google writes it, without the whitespace around it.
fn parse_client_id(text: &str) -> Result<String, GoogleError> {
    let client_id = text.trim();
    let well_formed = client_id
        .strip_suffix(CLIENT_ID_SUFFIX)
        .is_some_and(|head| {
            !head.is_empty()
                && head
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
        ] {
            assert_eq!(
                GoogleOauthClient::from_config(config(bad)).unwrap_err(),
                GoogleError::ClientId,
                "{bad:?}"
            );
        }
    }
}
