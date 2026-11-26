//! Google's OAuth endpoints, as ProxyBox calls them for people who sign in to Google
//! (`google-user`): the code a sign-in brings is traded for tokens here, with the client
//! secret, and a token ProxyBox cannot keep is revoked. The refresh token never leaves
//! ProxyBox.
//!
//! Access tokens are made from a sign-in's refresh token when a request needs one, and kept
//! in memory alone until shortly before they expire. They go only into requests, and only
//! while the client the person signed in through is still that client.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use jiff::{SignedDuration, Timestamp};
use mondenkind_core::SecretRef;
use mondenkind_http::{
    OriginClient, OriginDialer, error_chain, origin_client, upstream_tls_config,
};
use mondenkind_store::google::{GoogleOauthClient, GoogleUser};
use mondenkind_store::{SecretKind, SecretSource};
use serde::Deserialize;
use tracing::{debug, info, warn};

use crate::secrets::Secret;
use crate::state::{PersistentPolicy, SharedPolicy, read, write};

/// Where people are sent to sign in, with the sign-in's parameters.
pub const AUTHORIZATION_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
/// Where codes and refresh tokens are traded for tokens.
const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
/// Where a token is revoked, and with it the grant it is of.
const REVOKE_URL: &str = "https://oauth2.googleapis.com/revoke";
/// How long Google has to answer. Past it the call fails, rather than hang on a connection
/// that is going nowhere.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// A kept access token is replaced when less than this remains.
const RENEW_MARGIN: SignedDuration = SignedDuration::from_mins(5);
/// How long an access token lasts when Google does not say: its documented hour.
const ACCESS_TOKEN_LIFETIME: SignedDuration = SignedDuration::from_hours(1);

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

/// Why no access token could be made for a sign-in.
#[derive(Debug, thiserror::Error)]
pub enum TokenError {
    /// The sign-in cannot serve any more.
    #[error("{0}; sign in again: mondenkind user google login")]
    SignIn(String),
    /// The sign-in changed while its token was being made: what was made is not its.
    #[error("{0} changed while its access token was made; send the request again")]
    Changed(SecretRef),
    #[error(transparent)]
    Google(#[from] GoogleError),
}

/// An access token, and when Google stops taking it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessToken {
    pub token: Secret,
    pub expires_at: Timestamp,
}

/// A sign-in's access token, for the sign-in it is of.
#[derive(Clone)]
struct Kept {
    of: Signed,
    access: AccessToken,
}

/// Which sign-in: whose Google account, through which client, and its refresh token as
/// stored (the nonce is new at every store). A sign-in stored again, with other scopes
/// perhaps, never gets the tokens of the one before.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Signed {
    client_id: String,
    sub: String,
    nonce: Vec<u8>,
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
    /// How long `access_token` lasts, in seconds, if Google says.
    pub expires_in: Option<u64>,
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
    /// Each sign-in's access token.
    kept: Mutex<HashMap<SecretRef, Kept>>,
    /// One renewal at a time for each sign-in: the requests waiting meanwhile take the token
    /// it makes.
    renewing: Mutex<HashMap<SecretRef, Arc<tokio::sync::Mutex<()>>>>,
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
            kept: Mutex::new(HashMap::new()),
            renewing: Mutex::new(HashMap::new()),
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

    /// An access token acting as the person `secret`'s sign-in `user` is of: the one kept,
    /// else one made from the refresh token. None while the client signed in through is not
    /// that client any more, or the sign-in at `secret` is another one now.
    pub async fn access_token(
        &self,
        policy: &SharedPolicy,
        secret: &SecretRef,
        user: &GoogleUser,
    ) -> Result<AccessToken, TokenError> {
        let (of, _, _) = current(policy, secret, user)?;
        if let Some(access) = self.kept_for(secret, &of, Timestamp::now()) {
            return Ok(access);
        }
        let lock = self
            .renewing
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(secret.clone())
            .or_default()
            .clone();
        let _renewing = lock.lock().await;
        // Made while this waited, or the sign-in changed meanwhile.
        let (of, refresh, client_source) = current(policy, secret, user)?;
        if let Some(access) = self.kept_for(secret, &of, Timestamp::now()) {
            return Ok(access);
        }
        let client_secret = crate::secrets::read_source(&user.client, &client_source)
            .map_err(|e| TokenError::SignIn(e.to_string()))?;
        let refresh = crate::secrets::read_source(secret, &refresh)
            .map_err(|e| TokenError::SignIn(e.to_string()))?;
        let tokens = self
            .tokens(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh.expose()),
                ("client_id", &user.client_id),
                ("client_secret", client_secret.expose()),
            ])
            .await
            .map_err(|error| match error {
                GoogleError::OAuth { error, .. } if error == "invalid_grant" => {
                    TokenError::SignIn("the sign-in expired or was revoked on Google".to_owned())
                }
                other => other.into(),
            })?;
        let expires_at = Timestamp::now()
            + tokens
                .expires_in
                .and_then(|s| i64::try_from(s).ok())
                .map_or(ACCESS_TOKEN_LIFETIME, SignedDuration::from_secs);
        let mut of = of;
        // Google may give a new refresh token, to take the old one's place.
        let rotated = tokens
            .refresh_token
            .filter(|next| *next != refresh)
            .and_then(|next| match crate::secrets::vault() {
                Some(vault) => Some(vault.seal(secret, next.expose())),
                None => {
                    warn!(%secret, "no vault to keep the new refresh token in");
                    None
                }
            });
        let access = AccessToken {
            token: tokens.access_token,
            expires_at,
        };
        // Stored and kept under one lock, against the sign-in and its client as they are now:
        // one replaced, or a client changed or gone, while Google was asked gets nothing of
        // what was made.
        {
            let mut policy = write(policy);
            if let Some((nonce, sealed)) = rotated {
                match policy.renew_owned_secret(secret, &of.nonce, nonce.clone(), sealed) {
                    Ok(true) => {
                        debug!(%secret, "refresh token renewed");
                        of.nonce = nonce;
                    }
                    // Replaced meanwhile: said below.
                    Ok(false) => {}
                    Err(error) => {
                        warn!(%secret, %error, "the new refresh token could not be stored");
                    }
                }
            }
            let (now, _, _) = current_in(&policy, secret, user)?;
            if now != of {
                warn!(%secret, "the sign-in was replaced while its access token was made; the token is not used");
                return Err(TokenError::Changed(secret.clone()));
            }
            self.keep(secret, of, access.clone());
        }
        info!(%secret, account = user.who(), expires_at = %access.expires_at, "Google access token made");
        Ok(access)
    }

    /// Keeps the access token a sign-in came with, so that the first request needs none
    /// made: `nonce` is the one the sign-in's refresh token was stored with.
    pub(crate) fn seed(
        &self,
        secret: &SecretRef,
        user: &GoogleUser,
        nonce: Vec<u8>,
        token: Secret,
        expires_in: Option<u64>,
    ) {
        let Some(lasts) = expires_in.and_then(|s| i64::try_from(s).ok()) else {
            return;
        };
        let of = Signed {
            client_id: user.client_id.clone(),
            sub: user.sub.clone(),
            nonce,
        };
        let access = AccessToken {
            token,
            expires_at: Timestamp::now() + SignedDuration::from_secs(lasts),
        };
        self.keep(secret, of, access);
    }

    fn keep(&self, secret: &SecretRef, of: Signed, access: AccessToken) {
        self.kept
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(secret.clone(), Kept { of, access });
    }

    fn kept_for(&self, secret: &SecretRef, of: &Signed, now: Timestamp) -> Option<AccessToken> {
        self.kept
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(secret)
            .filter(|kept| {
                kept.of == *of && kept.access.expires_at.duration_since(now) > RENEW_MARGIN
            })
            .map(|kept| kept.access.clone())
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
            expires_in: Option<u64>,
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
            expires_in: answer.expires_in,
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

/// The sign-in at `secret` as stored now, while it is `user` and the client it signed in
/// through is still that client: which it is, where its refresh token is, and where the
/// client's secret is. Read without either.
fn current(
    policy: &SharedPolicy,
    secret: &SecretRef,
    user: &GoogleUser,
) -> Result<(Signed, SecretSource, SecretSource), TokenError> {
    current_in(&read(policy), secret, user)
}

/// As [`current`], under a lock the caller holds.
fn current_in(
    policy: &PersistentPolicy,
    secret: &SecretRef,
    user: &GoogleUser,
) -> Result<(Signed, SecretSource, SecretSource), TokenError> {
    let definitions = policy.definitions();
    let spec = definitions
        .secret(&secret.owner, &secret.name)
        .ok_or_else(|| TokenError::SignIn(format!("{secret} is gone")))?;
    let nonce = match (&spec.kind, &spec.source) {
        (SecretKind::GoogleUser(now), SecretSource::Stored { nonce, .. }) if now == user => {
            nonce.clone()
        }
        // Signed in again since the request was looked at.
        _ => return Err(TokenError::Changed(secret.clone())),
    };
    let client = definitions
        .secret(&user.client.owner, &user.client.name)
        .ok_or_else(|| {
            TokenError::SignIn(format!(
                "the client {} signed in through is gone",
                user.client
            ))
        })?;
    match &client.kind {
        SecretKind::GoogleOauthClient(now) if user.signed_in_through(now) => {}
        _ => {
            return Err(TokenError::SignIn(format!(
                "{} is not the client {} signed in through any more",
                user.client,
                user.who()
            )));
        }
    }
    let of = Signed {
        client_id: user.client_id.clone(),
        sub: user.sub.clone(),
        nonce,
    };
    Ok((of, spec.source.clone(), client.source.clone()))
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

    use mondenkind_core::{Attachment, Principal, UserId};
    use mondenkind_store::{Definitions, OwnedSecret};

    use crate::google_login::tests::{CLIENT_ID, Fake, client, fake_google};

    fn secret() -> SecretRef {
        "user:alice/google".parse().unwrap()
    }

    fn client_ref() -> SecretRef {
        "user:alice/google-login".parse().unwrap()
    }

    pub(crate) fn user() -> GoogleUser {
        GoogleUser {
            client: client_ref(),
            client_id: CLIENT_ID.into(),
            sub: "1078".into(),
            email: Some("alice@example.com".into()),
            scopes: vec!["gmail.readonly".into(), "openid".into()],
        }
    }

    /// Stores `value` as alice's `secret`, of `kind`.
    pub(crate) fn store(policy: &SharedPolicy, secret: &SecretRef, kind: SecretKind, value: &str) {
        let (nonce, sealed) = crate::secrets::test_vault().seal(secret, value);
        write(policy)
            .put_owned_secret(OwnedSecret {
                owner: secret.owner.clone(),
                name: secret.name.clone(),
                spec: mondenkind_store::SecretSpec {
                    kind,
                    source: SecretSource::Stored { nonce, sealed },
                    description: String::new(),
                    readable: false,
                },
                updated_at: Timestamp::now(),
                updated_by: UserId::new("alice").unwrap(),
            })
            .unwrap();
    }

    /// alice keeps the client `user:alice/google-login` and has signed in through it as
    /// `user:alice/google`, both stored.
    pub(crate) fn signed_in(definitions: Definitions) -> SharedPolicy {
        let policy =
            crate::state::shared_in_memory_with(definitions.policy().unwrap(), definitions);
        store(
            &policy,
            &client_ref(),
            SecretKind::GoogleOauthClient(client()),
            "GOCSPX-secret",
        );
        store(
            &policy,
            &secret(),
            SecretKind::GoogleUser(user()),
            "1//refresh-0",
        );
        policy
    }

    async fn google_with_alice() -> (Arc<Google>, Arc<Fake>, SharedPolicy) {
        crate::secrets::test_vault();
        let (fake, base) = fake_google().await;
        let definitions = Definitions {
            attachments: std::collections::BTreeMap::from([(
                Principal::User(UserId::new("alice").unwrap()),
                Attachment::default(),
            )]),
            ..Definitions::default()
        };
        (Arc::new(test_google(base)), fake, signed_in(definitions))
    }

    #[tokio::test]
    async fn access_tokens_are_made_from_the_refresh_token_and_kept_in_memory() {
        let (google, fake, policy) = google_with_alice().await;
        // Two requests at once: one token is made, for both.
        let (secret_ref, user_now) = (secret(), user());
        let (first, second) = tokio::join!(
            google.access_token(&policy, &secret_ref, &user_now),
            google.access_token(&policy, &secret_ref, &user_now)
        );
        let first = first.unwrap();
        assert_eq!(first.token.expose(), "ya29.1-from-1//refresh-0");
        assert_eq!(second.unwrap(), first);
        assert!(first.expires_at > Timestamp::now() + SignedDuration::from_mins(59));
        let again = google
            .access_token(&policy, &secret(), &user())
            .await
            .unwrap();
        assert_eq!(again, first);
        let calls = fake.calls.lock().unwrap().clone();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0]["grant_type"], "refresh_token");
        assert_eq!(calls[0]["refresh_token"], "1//refresh-0");
        assert_eq!(calls[0]["client_id"], CLIENT_ID);
        assert_eq!(calls[0]["client_secret"], "GOCSPX-secret");

        // One about to expire is not used.
        google
            .kept
            .lock()
            .unwrap()
            .get_mut(&secret())
            .unwrap()
            .access
            .expires_at = Timestamp::now() + SignedDuration::from_mins(4);
        let renewed = google
            .access_token(&policy, &secret(), &user())
            .await
            .unwrap();
        assert_eq!(renewed.token.expose(), "ya29.2-from-1//refresh-0");

        // A sign-in stored again under the name gets tokens of its own.
        store(
            &policy,
            &secret(),
            SecretKind::GoogleUser(user()),
            "1//refresh-1",
        );
        let fresh = google
            .access_token(&policy, &secret(), &user())
            .await
            .unwrap();
        assert_eq!(fresh.token.expose(), "ya29.3-from-1//refresh-1");
    }

    #[tokio::test]
    async fn the_token_a_sign_in_came_with_serves_first() {
        let (google, fake, policy) = google_with_alice().await;
        let nonce = match &crate::secrets::spec(&read(&policy), &secret())
            .unwrap()
            .source
        {
            SecretSource::Stored { nonce, .. } => nonce.clone(),
            other => panic!("{other:?}"),
        };
        google.seed(
            &secret(),
            &user(),
            nonce,
            Secret::new("ya29.seeded".into()),
            Some(3599),
        );
        let token = google
            .access_token(&policy, &secret(), &user())
            .await
            .unwrap();
        assert_eq!(token.token.expose(), "ya29.seeded");
        assert!(fake.calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_sign_in_serves_only_while_its_client_is_that_client() {
        let (google, fake, policy) = google_with_alice().await;
        google
            .access_token(&policy, &secret(), &user())
            .await
            .unwrap();
        // The client's secret is stored over with another client: nothing of the sign-in
        // serves any more, the token kept included.
        store(
            &policy,
            &client_ref(),
            SecretKind::GoogleOauthClient(GoogleOauthClient {
                client_id: "5678-efgh.apps.googleusercontent.com".into(),
            }),
            "GOCSPX-other",
        );
        let error = google
            .access_token(&policy, &secret(), &user())
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "user:alice/google-login is not the client alice@example.com signed in through any more; sign in again: mondenkind user google login"
        );
        // Nor once it is gone.
        write(&policy)
            .delete_owned_secret(
                &client_ref().owner,
                &client_ref().name,
                &UserId::new("alice").unwrap(),
                Timestamp::now(),
            )
            .unwrap();
        let error = google
            .access_token(&policy, &secret(), &user())
            .await
            .unwrap_err();
        assert!(error.to_string().contains("is gone"), "{error}");
        assert_eq!(fake.calls.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_token_made_while_the_sign_in_changed_is_not_used() {
        let (google, fake, policy) = google_with_alice().await;
        // The client is stored over with another while Google makes the token.
        let during = policy.clone();
        *fake.during_renewal.lock().unwrap() = Some(Box::new(move || {
            store(
                &during,
                &client_ref(),
                SecretKind::GoogleOauthClient(GoogleOauthClient {
                    client_id: "5678-efgh.apps.googleusercontent.com".into(),
                }),
                "GOCSPX-other",
            );
        }));
        let error = google
            .access_token(&policy, &secret(), &user())
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("is not the client alice@example.com signed in through any more"),
            "{error}"
        );
        assert!(google.kept.lock().unwrap().is_empty());

        // The client is back; the sign-in is stored again while Google makes the token, and
        // Google gives a new refresh token too: neither the token nor that refresh token is
        // the new sign-in's.
        store(
            &policy,
            &client_ref(),
            SecretKind::GoogleOauthClient(client()),
            "GOCSPX-secret",
        );
        *fake.rotate.lock().unwrap() = true;
        let during = policy.clone();
        *fake.during_renewal.lock().unwrap() = Some(Box::new(move || {
            store(
                &during,
                &secret(),
                SecretKind::GoogleUser(user()),
                "1//refresh-new",
            );
        }));
        let error = google
            .access_token(&policy, &secret(), &user())
            .await
            .unwrap_err();
        assert!(matches!(error, TokenError::Changed(_)), "{error}");
        assert_eq!(
            error.to_string(),
            "user:alice/google changed while its access token was made; send the request again"
        );
        assert!(google.kept.lock().unwrap().is_empty());
        let stored = {
            let policy = read(&policy);
            let spec = crate::secrets::spec(&policy, &secret()).unwrap();
            crate::secrets::read_source(&secret(), &spec.source)
                .unwrap()
                .expose()
                .to_owned()
        };
        assert_eq!(stored, "1//refresh-new");
        // The new sign-in gets a token of its own.
        let token = google
            .access_token(&policy, &secret(), &user())
            .await
            .unwrap();
        assert!(
            token.token.expose().ends_with("-from-1//refresh-new"),
            "{token:?}"
        );
    }

    #[tokio::test]
    async fn a_revoked_sign_in_says_to_sign_in_again() {
        let (google, fake, policy) = google_with_alice().await;
        *fake.refuse_refresh.lock().unwrap() = true;
        let error = google
            .access_token(&policy, &secret(), &user())
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "the sign-in expired or was revoked on Google; sign in again: mondenkind user google login"
        );
    }

    #[tokio::test]
    async fn a_new_refresh_token_takes_the_old_ones_place() {
        let (google, fake, policy) = google_with_alice().await;
        *fake.rotate.lock().unwrap() = true;
        let token = google
            .access_token(&policy, &secret(), &user())
            .await
            .unwrap();
        let stored = {
            let policy = read(&policy);
            let spec = crate::secrets::spec(&policy, &secret()).unwrap();
            crate::secrets::read_source(&secret(), &spec.source)
                .unwrap()
                .expose()
                .to_owned()
        };
        assert_eq!(stored, "1//rotated-1");
        // Kept for the refresh token as stored now.
        assert_eq!(
            google
                .access_token(&policy, &secret(), &user())
                .await
                .unwrap(),
            token
        );
        assert_eq!(fake.calls.lock().unwrap().len(), 1);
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
