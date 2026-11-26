//! Google's OAuth endpoints, as ProxyBox calls them for people who sign in to Google
//! (`google-user`): the code a sign-in brings is traded for tokens here, with the client
//! secret, and a token ProxyBox cannot keep is revoked. The refresh token never leaves
//! ProxyBox.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use mondenkind_http::{
    OriginClient, OriginDialer, error_chain, origin_client, upstream_tls_config,
};
use mondenkind_store::google::GoogleOauthClient;
use serde::Deserialize;

use crate::secrets::Secret;

/// Where people are sent to sign in, with the sign-in's parameters.
pub const AUTHORIZATION_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
/// Where codes and refresh tokens are traded for tokens.
const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
/// Where a token is revoked, and with it the grant it is of.
const REVOKE_URL: &str = "https://oauth2.googleapis.com/revoke";
/// How long Google has to answer. Past it the call fails, rather than hang on a connection
/// that is going nowhere.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, thiserror::Error)]
pub enum GoogleError {
    #[error("TLS configuration for Google: {0}")]
    Tls(rustls::Error),
    #[error("Google did not answer: {0}")]
    Transport(String),
    /// An OAuth error, as Google gave it.
    #[error("Google said {}", oauth_error(.error, .description.as_deref()))]
    OAuth {
        error: String,
        description: Option<String>,
    },
    #[error("Google answered {status}: {detail}")]
    Refused { status: u16, detail: String },
    #[error("Google's answer could not be read: {0}")]
    Answer(String),
}

fn oauth_error(error: &str, description: Option<&str>) -> String {
    match description {
        Some(description) => format!("{error}: {description}"),
        None => error.to_owned(),
    }
}

/// What the token endpoint gives.
pub(crate) struct Tokens {
    pub access_token: Secret,
    pub refresh_token: Option<Secret>,
    /// The scopes granted, space separated.
    pub scope: Option<String>,
    pub id_token: Option<String>,
}

/// Talks to Google's OAuth endpoints.
pub struct Google {
    client: OriginClient<Arc<dyn OriginDialer>, Full<Bytes>>,
    /// Where to talk instead of Google's endpoints, `{base}/token` and `{base}/revoke`; for
    /// tests.
    base_override: Option<String>,
}

impl std::fmt::Debug for Google {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Google")
            .field("base_override", &self.base_override)
            .finish_non_exhaustive()
    }
}

impl Google {
    /// Talks to Google through `origins`, the host's network, as the GitHub minter does.
    pub fn new(origins: Arc<dyn OriginDialer>) -> Result<Self, GoogleError> {
        let tls = upstream_tls_config().map_err(GoogleError::Tls)?;
        Ok(Self {
            client: origin_client(origins, tls),
            base_override: None,
        })
    }

    /// Talks to `base` instead of Google; for tests. No trailing slash.
    pub fn with_base(mut self, base: impl Into<String>) -> Self {
        self.base_override = Some(base.into());
        self
    }

    fn url(&self, google: &str, path: &str) -> String {
        match &self.base_override {
            Some(base) => format!("{base}{path}"),
            None => google.to_owned(),
        }
    }

    /// Trades the code a sign-in brought for tokens, with the client secret, the PKCE
    /// `verifier` and the `redirect_uri` the sign-in was started with.
    pub(crate) async fn exchange_code(
        &self,
        client: &GoogleOauthClient,
        client_secret: &Secret,
        code: &str,
        verifier: &Secret,
        redirect_uri: &str,
    ) -> Result<Tokens, GoogleError> {
        self.tokens(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("client_id", &client.client_id),
            ("client_secret", client_secret.expose()),
            ("code_verifier", verifier.expose()),
            ("redirect_uri", redirect_uri),
        ])
        .await
    }

    /// Asks the token endpoint with `form`.
    async fn tokens(&self, form: &[(&str, &str)]) -> Result<Tokens, GoogleError> {
        #[derive(Deserialize)]
        struct Answer {
            access_token: String,
            #[serde(default)]
            refresh_token: Option<String>,
            #[serde(default)]
            scope: Option<String>,
            #[serde(default)]
            id_token: Option<String>,
        }
        let (status, bytes) = self
            .send(form_post(&self.url(TOKEN_URL, "/token"), form))
            .await?;
        refusal(status, &bytes)?;
        let answer: Answer =
            serde_json::from_slice(&bytes).map_err(|e| GoogleError::Answer(e.to_string()))?;
        Ok(Tokens {
            access_token: Secret::new(answer.access_token),
            refresh_token: answer.refresh_token.map(Secret::new),
            scope: answer.scope,
            id_token: answer.id_token,
        })
    }

    /// Revokes `token`, an access or a refresh token. Google ends the whole grant it is of:
    /// every token of that Google account through that client. One Google no longer takes
    /// (`invalid_token`) is ended already.
    pub(crate) async fn revoke(&self, token: &Secret) -> Result<(), GoogleError> {
        let (status, bytes) = self
            .send(form_post(
                &self.url(REVOKE_URL, "/revoke"),
                &[("token", token.expose())],
            ))
            .await?;
        match refusal(status, &bytes) {
            Err(GoogleError::OAuth { error, .. }) if error == "invalid_token" => Ok(()),
            other => other,
        }
    }

    /// Sends `request` to Google and reads the whole answer, within [`REQUEST_TIMEOUT`].
    async fn send(
        &self,
        request: http::Request<Full<Bytes>>,
    ) -> Result<(http::StatusCode, Bytes), GoogleError> {
        let exchange = async {
            let response = self
                .client
                .request(request)
                .await
                .map_err(|e| GoogleError::Transport(error_chain(&e)))?;
            let status = response.status();
            let bytes = response
                .into_body()
                .collect()
                .await
                .map_err(|e| GoogleError::Transport(error_chain(&e)))?
                .to_bytes();
            Ok::<_, GoogleError>((status, bytes))
        };
        tokio::time::timeout(REQUEST_TIMEOUT, exchange)
            .await
            .map_err(|_| {
                GoogleError::Transport(format!(
                    "no answer within {} seconds",
                    REQUEST_TIMEOUT.as_secs()
                ))
            })?
    }
}

/// What an answer refuses: an OAuth error, whatever the status, else any status that is no
/// success.
fn refusal(status: http::StatusCode, bytes: &[u8]) -> Result<(), GoogleError> {
    #[derive(Deserialize)]
    struct Error {
        error: String,
        #[serde(default)]
        error_description: Option<String>,
    }
    if let Ok(error) = serde_json::from_slice::<Error>(bytes) {
        return Err(GoogleError::OAuth {
            error: error.error,
            description: error.error_description,
        });
    }
    if !status.is_success() {
        return Err(GoogleError::Refused {
            status: status.as_u16(),
            detail: String::from_utf8_lossy(bytes).chars().take(200).collect(),
        });
    }
    Ok(())
}

/// A form POST asking for JSON back, as Google's OAuth endpoints take it.
fn form_post(url: &str, pairs: &[(&str, &str)]) -> http::Request<Full<Bytes>> {
    let body = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish();
    http::Request::post(url)
        .header(http::header::ACCEPT, "application/json")
        .header(http::header::USER_AGENT, "mondenkind")
        .header(
            http::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body(Full::new(Bytes::from(body)))
        .expect("static request parts")
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A client of Google's for tests, reaching `base` plainly.
    pub(crate) fn test_google(base: String) -> Google {
        Google::new(crate::github::tests::tcp_origins())
            .unwrap()
            .with_base(base)
    }

    #[test]
    fn oauth_errors_are_given_as_google_gave_them() {
        let refused = |status: u16, body: &str| {
            refusal(http::StatusCode::from_u16(status).unwrap(), body.as_bytes())
                .unwrap_err()
                .to_string()
        };
        assert_eq!(
            refused(
                400,
                r#"{"error":"invalid_grant","error_description":"Bad Request"}"#
            ),
            "Google said invalid_grant: Bad Request"
        );
        assert_eq!(
            refused(401, r#"{"error":"invalid_client"}"#),
            "Google said invalid_client"
        );
        assert_eq!(
            refused(502, "<html>bad gateway</html>"),
            "Google answered 502: <html>bad gateway</html>"
        );
        assert!(refusal(http::StatusCode::OK, br#"{"access_token":"x"}"#).is_ok());
    }
}
