//! PagerDuty's OAuth token endpoint, as ProxyBox calls it for a `pagerduty-app` and for the
//! people signed in through one (`pagerduty-user`). The client secret and the refresh tokens
//! never leave ProxyBox.
//!
//! An App's own token (the client credentials grant) asks for the App's account,
//! `as_account-<region>.<subdomain>`, and the scopes a grant narrows it to. PagerDuty answers
//! a scope it does not know by leaving it out, so a token is used only once its `scope` holds
//! everything asked for. A person's token is made from their sign-in's refresh token, and
//! PagerDuty gives a new refresh token with it, which takes the stored one's place.
//!
//! Tokens are kept in memory alone, until five minutes before they expire, and made one at a
//! time for the same ask. PagerDuty has no way to revoke a token but the App's "Revoke All
//! Tokens", after which a token kept would be refused for up to a day: when PagerDuty answers
//! a request with `401`, the token ProxyBox put in is dropped, and the next request gets a new
//! one; at most once a minute for a secret.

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
use mondenkind_store::pagerduty::{PagerdutyApp, PagerdutyUser, Region};
use mondenkind_store::{SecretKind, SecretSource};
use serde::Deserialize;
use tracing::{debug, info, warn};

use crate::oauth::form_post;
use crate::secrets::Secret;
use crate::state::{PersistentPolicy, SharedPolicy, read, write};

/// Where people are sent to sign in, with the sign-in's parameters; for every region.
pub const AUTHORIZATION_URL: &str = "https://identity.pagerduty.com/oauth/authorize";
/// Where every token is made, for every region.
const TOKEN_URL: &str = "https://identity.pagerduty.com/oauth/token";
/// How long PagerDuty has to answer. Past it the call fails, rather than hang on a connection
/// that is going nowhere.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// A kept token is replaced when less than this remains.
const RENEW_MARGIN: SignedDuration = SignedDuration::from_mins(5);
/// How long a token is taken to last when PagerDuty does not say: an hour, well within the
/// day its tokens last.
const TOKEN_LIFETIME: SignedDuration = SignedDuration::from_hours(1);
/// How often a secret's token may be dropped for a `401`: what PagerDuty refuses is made
/// again, but not on every request while it refuses everything.
const DROP_INTERVAL: SignedDuration = SignedDuration::from_mins(1);
/// Why a sign-in whose refresh token PagerDuty refuses (`invalid_grant`) cannot serve.
const SIGN_IN_REFUSED: &str =
    "PagerDuty no longer accepts the sign-in, which was revoked or has expired";

#[derive(Debug, thiserror::Error)]
pub enum PagerdutyError {
    #[error("TLS configuration for PagerDuty: {0}")]
    Tls(rustls::Error),
    #[error("PagerDuty did not answer: {0}")]
    Transport(String),
    /// An OAuth error, as PagerDuty gave it.
    #[error("PagerDuty said {}", oauth_error(.error, .description.as_deref()))]
    OAuth {
        error: String,
        description: Option<String>,
    },
    #[error("PagerDuty answered {status}: {detail}")]
    Refused { status: u16, detail: String },
    #[error("PagerDuty's answer could not be read: {0}")]
    Answer(String),
}

/// Why no token could be made for a secret.
#[derive(Debug, thiserror::Error)]
pub enum TokenError {
    /// The App cannot serve as it is.
    #[error("{0}")]
    App(String),
    /// PagerDuty left out the App's account (`as_account-<region>.<subdomain>`).
    #[error(
        "PagerDuty did not grant the App's account ({0}); check that the App belongs to that account (its subdomain and region), and ProxyBox does not use a token without it"
    )]
    Account(String),
    /// PagerDuty left out scopes asked for, as it does those the App was not given.
    #[error(
        "PagerDuty did not grant {}; the App may not have them on PagerDuty, and ProxyBox does not use a token without them",
        .0.join(", ")
    )]
    Missing(Vec<String>),
    /// The sign-in cannot serve any more; `again` signs in again as it.
    #[error("{reason}; sign in again: {again}")]
    SignIn { reason: String, again: String },
    /// The secret changed while its token was being made: what was made is not its.
    #[error("{0} changed while its access token was made; send the request again")]
    Changed(SecretRef),
    #[error(transparent)]
    Pagerduty(#[from] PagerdutyError),
}

/// A token ProxyBox made, when PagerDuty stops taking it, and which one it is, for a request
/// it was put into to name it should PagerDuty refuse it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessToken {
    pub token: Secret,
    pub expires_at: Timestamp,
    pub serial: u64,
}

/// What an App's token is asked for: the secret, which App it is, and the scopes.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct AppAsk {
    secret: SecretRef,
    client_id: String,
    subdomain: String,
    region: Region,
    /// Where the client secret is: its file, or the nonce of the value stored last, which is
    /// new at every store. A secret replaced does not get the tokens of the one before.
    source: String,
    /// Sorted.
    scopes: Vec<String>,
}

impl TokenError {
    /// The sign-in at `secret` cannot serve for `reason`, another than PagerDuty refusing it.
    /// Its App may not serve either (gone, another App now, its client secret unreadable), so
    /// which App to sign in through is left to the person.
    fn sign_in(secret: &SecretRef, reason: impl Into<String>) -> Self {
        Self::SignIn {
            reason: reason.into(),
            again: sign_in_again(secret, "<owner/name>", &[]),
        }
    }

    /// PagerDuty refused the refresh token of the sign-in at `secret`, of `user`, whose App
    /// is still the App it signed in through: signing in again is through that App, for the
    /// scopes PagerDuty allowed, so that no more is asked for than before. A sign-in PagerDuty
    /// allowed none for leaves them to the person: with no `--scope`, every one of the App's
    /// would be asked for.
    fn refused(secret: &SecretRef, user: &PagerdutyUser) -> Self {
        let mut scopes: Vec<&str> = user
            .scopes
            .iter()
            .map(String::as_str)
            .filter(|scope| !crate::pagerduty_login::proxyboxs_own(scope))
            .collect();
        if scopes.is_empty() {
            scopes.push("<scope>");
        }
        Self::SignIn {
            reason: SIGN_IN_REFUSED.to_owned(),
            again: sign_in_again(secret, &user.app.to_string(), &scopes),
        }
    }
}

/// The command that signs in again as the sign-in at `secret`, through `app`, asking for
/// `scopes` (all the App's when none), under the sign-in's name where that is not the one a
/// sign-in gets by default.
fn sign_in_again(secret: &SecretRef, app: &str, scopes: &[&str]) -> String {
    let mut command = format!("mondenkind user pagerduty login --app {app}");
    for scope in scopes {
        command.push_str(&format!(" --scope {scope}"));
    }
    if secret.name.as_str() != crate::pagerduty_login::DEFAULT_NAME {
        command.push_str(&format!(" --name {}", secret.name));
    }
    command
}

impl AppAsk {
    fn new(
        secret: &SecretRef,
        app: &PagerdutyApp,
        source: &SecretSource,
        scopes: &[String],
    ) -> Self {
        let mut scopes = scopes.to_vec();
        scopes.sort();
        scopes.dedup();
        Self {
            secret: secret.clone(),
            client_id: app.client_id.clone(),
            subdomain: app.subdomain.clone(),
            region: app.region,
            source: source_version(source),
            scopes,
        }
    }
}

/// Which version of a value `source` is: its file, or the nonce of the value stored last.
fn source_version(source: &SecretSource) -> String {
    match source {
        SecretSource::File(path) => format!("file:{}", path.display()),
        SecretSource::Stored { nonce, .. } => format!(
            "stored:{}",
            nonce.iter().map(|b| format!("{b:02x}")).collect::<String>()
        ),
    }
}

/// Which sign-in: whose account through which App, and its refresh token as stored (the
/// nonce is new at every store). A sign-in stored again never gets the tokens of the one
/// before.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Signed {
    client_id: String,
    subdomain: String,
    region: Region,
    user_id: String,
    nonce: Vec<u8>,
}

/// A sign-in's access token, for the sign-in it is of.
#[derive(Clone)]
struct UserKept {
    of: Signed,
    access: AccessToken,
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
    /// How long `access_token` lasts, in seconds, if PagerDuty says.
    pub expires_in: Option<u64>,
    pub refresh_token: Option<Secret>,
    /// The scopes granted, space separated.
    pub scope: Option<String>,
    pub id_token: Option<String>,
}

impl Tokens {
    /// When `access_token` stops being taken, for an answer to a call made at `now`.
    pub(crate) fn expires_at(&self, now: Timestamp) -> Timestamp {
        now + self
            .expires_in
            .and_then(|s| i64::try_from(s).ok())
            .map_or(TOKEN_LIFETIME, SignedDuration::from_secs)
    }
}

/// The scopes of `asked` that the answer's `scope` leaves out; all of them when it says none.
pub(crate) fn missing(asked: &[String], scope: Option<&str>) -> Vec<String> {
    let granted: Vec<&str> = scope.unwrap_or("").split_ascii_whitespace().collect();
    asked
        .iter()
        .filter(|asked| !granted.contains(&asked.as_str()))
        .cloned()
        .collect()
}

/// Talks to PagerDuty's token endpoint, and keeps the tokens it got.
pub struct Pagerduty {
    client: OriginClient<Arc<dyn OriginDialer>, Full<Bytes>>,
    /// Where to talk instead of PagerDuty, `{base}/oauth/token`; for tests.
    base_override: Option<String>,
    /// Apps' tokens, by what they were asked for.
    apps: Mutex<HashMap<AppAsk, AccessToken>>,
    /// One App token at a time for the same ask: the requests waiting meanwhile take the one
    /// it makes.
    asking: Mutex<HashMap<AppAsk, Arc<tokio::sync::Mutex<()>>>>,
    /// Each sign-in's access token.
    users: Mutex<HashMap<SecretRef, UserKept>>,
    /// One renewal at a time for each sign-in.
    renewing: Mutex<HashMap<SecretRef, Arc<tokio::sync::Mutex<()>>>>,
    /// When a secret's token was last dropped for a `401`.
    dropped: Mutex<HashMap<SecretRef, Timestamp>>,
    /// The serial of the next token made.
    serial: std::sync::atomic::AtomicU64,
}

impl std::fmt::Debug for Pagerduty {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pagerduty")
            .field("base_override", &self.base_override)
            .finish_non_exhaustive()
    }
}

fn locked<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

impl Pagerduty {
    /// Talks to PagerDuty through `origins`, the host's network, as the GitHub minter does.
    pub fn new(origins: Arc<dyn OriginDialer>) -> Result<Self, PagerdutyError> {
        let tls = upstream_tls_config().map_err(PagerdutyError::Tls)?;
        Ok(Self {
            client: origin_client(origins, tls),
            base_override: None,
            apps: Mutex::new(HashMap::new()),
            asking: Mutex::new(HashMap::new()),
            users: Mutex::new(HashMap::new()),
            renewing: Mutex::new(HashMap::new()),
            dropped: Mutex::new(HashMap::new()),
            serial: std::sync::atomic::AtomicU64::new(1),
        })
    }

    /// Talks to `base` instead of PagerDuty; for tests. No trailing slash.
    pub fn with_base(mut self, base: impl Into<String>) -> Self {
        self.base_override = Some(base.into());
        self
    }

    fn token_url(&self) -> String {
        match &self.base_override {
            Some(base) => format!("{base}/oauth/token"),
            None => TOKEN_URL.to_owned(),
        }
    }

    fn next_serial(&self) -> u64 {
        self.serial
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }

    /// A token of the App at `secret` for `scopes`, among the App's: the one kept, else one
    /// PagerDuty makes now, for the App's account. None from an answer that leaves out any of
    /// `scopes`, nor while the secret is not `app` any more.
    pub async fn app_token(
        &self,
        policy: &SharedPolicy,
        secret: &SecretRef,
        app: &PagerdutyApp,
        scopes: &[String],
    ) -> Result<AccessToken, TokenError> {
        let source = app_source_in(&read(policy), secret, app)?;
        let ask = AppAsk::new(secret, app, &source, scopes);
        if let Some(token) = self.kept_app(&ask, Timestamp::now()) {
            return Ok(token);
        }
        let lock = locked(&self.asking).entry(ask.clone()).or_default().clone();
        let _asking = lock.lock().await;
        // Made while this waited.
        if let Some(token) = self.kept_app(&ask, Timestamp::now()) {
            return Ok(token);
        }
        let client_secret = crate::secrets::read_source(secret, &source)
            .map_err(|e| TokenError::App(e.to_string()))?;
        let account = app.account_scope();
        let scope = std::iter::once(account.clone())
            .chain(ask.scopes.iter().cloned())
            .collect::<Vec<_>>()
            .join(" ");
        let asked_at = Timestamp::now();
        let tokens = self
            .tokens(&[
                ("grant_type", "client_credentials"),
                ("client_id", &app.client_id),
                ("client_secret", client_secret.expose()),
                ("scope", &scope),
            ])
            .await?;
        // The account first: a token of another account, or none, is no token of the App's.
        if !missing(std::slice::from_ref(&account), tokens.scope.as_deref()).is_empty() {
            warn!(%secret, %account, "PagerDuty left out the App's account; the App token is not used");
            return Err(TokenError::Account(account));
        }
        let missing = missing(&ask.scopes, tokens.scope.as_deref());
        if !missing.is_empty() {
            warn!(%secret, missing = missing.join(" "), "PagerDuty left out scopes asked for; the App token is not used");
            return Err(TokenError::Missing(missing));
        }
        let token = AccessToken {
            expires_at: tokens.expires_at(asked_at),
            token: tokens.access_token,
            serial: self.next_serial(),
        };
        // Replaced or gone while PagerDuty was asked: what was made is not the App's now.
        let still = app_source_in(&read(policy), secret, app)
            .is_ok_and(|now| source_version(&now) == ask.source);
        if !still {
            warn!(%secret, "the App was replaced while its token was made; the token is not used");
            return Err(TokenError::Changed(secret.clone()));
        }
        locked(&self.apps).insert(ask, token.clone());
        info!(%secret, account = %app.subdomain, scopes = scopes.join(" "), expires_at = %token.expires_at, "PagerDuty App token made");
        Ok(token)
    }

    fn kept_app(&self, ask: &AppAsk, now: Timestamp) -> Option<AccessToken> {
        locked(&self.apps)
            .get(ask)
            .filter(|token| token.expires_at.duration_since(now) > RENEW_MARGIN)
            .cloned()
    }

    /// An access token acting as the person `secret`'s sign-in `user` is of: the one kept,
    /// else one made from the refresh token, whose successor takes its place. None while the
    /// App signed in through is not that App any more, or the sign-in at `secret` is another
    /// one now.
    pub async fn user_token(
        &self,
        policy: &SharedPolicy,
        secret: &SecretRef,
        user: &PagerdutyUser,
    ) -> Result<AccessToken, TokenError> {
        let (of, _, _) = current_in(&read(policy), secret, user)?;
        if let Some(access) = self.kept_user(secret, &of, Timestamp::now()) {
            return Ok(access);
        }
        let lock = locked(&self.renewing)
            .entry(secret.clone())
            .or_default()
            .clone();
        let _renewing = lock.lock().await;
        // Made while this waited, or the sign-in changed meanwhile.
        let (of, refresh, app_source) = current_in(&read(policy), secret, user)?;
        if let Some(access) = self.kept_user(secret, &of, Timestamp::now()) {
            return Ok(access);
        }
        let client_secret = crate::secrets::read_source(&user.app, &app_source)
            .map_err(|e| TokenError::sign_in(secret, e.to_string()))?;
        let refresh = crate::secrets::read_source(secret, &refresh)
            .map_err(|e| TokenError::sign_in(secret, e.to_string()))?;
        let asked_at = Timestamp::now();
        let tokens = self
            .tokens(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh.expose()),
                ("client_id", &user.client_id),
                ("client_secret", client_secret.expose()),
            ])
            .await
            .map_err(|error| match error {
                // PagerDuty says the same of a sign-in revoked (the App's Revoke All Tokens)
                // and of one that lapsed: which it was is not said. The App was found to be
                // the one signed in through just before.
                PagerdutyError::OAuth { error, .. } if error == "invalid_grant" => {
                    TokenError::refused(secret, user)
                }
                other => other.into(),
            })?;
        let access = AccessToken {
            expires_at: tokens.expires_at(asked_at),
            token: tokens.access_token,
            serial: self.next_serial(),
        };
        let mut of = of;
        // PagerDuty gives a new refresh token, to take the old one's place.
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
        // Stored and kept under one lock, against the sign-in and its App as they are now:
        // one replaced, or an App changed or gone, while PagerDuty was asked gets nothing of
        // what was made.
        {
            let mut policy = write(policy);
            if let Some((nonce, sealed)) = rotated {
                match policy.renew_owned_secret(secret, &of.nonce, nonce.clone(), sealed) {
                    Ok(true) => {
                        info!(%secret, account = user.who(), "refresh token renewed: PagerDuty gave a new one, stored in place of the old");
                        of.nonce = nonce;
                    }
                    // Replaced meanwhile: said below.
                    Ok(false) => {}
                    Err(error) => {
                        warn!(%secret, %error, "the new refresh token could not be stored; the sign-in ends when this access token expires");
                    }
                }
            }
            let (now, _, _) = current_in(&policy, secret, user)?;
            if now != of {
                warn!(%secret, "the sign-in was replaced while its access token was made; the token is not used");
                return Err(TokenError::Changed(secret.clone()));
            }
            locked(&self.users).insert(
                secret.clone(),
                UserKept {
                    of,
                    access: access.clone(),
                },
            );
        }
        info!(%secret, account = user.who(), expires_at = %access.expires_at, "PagerDuty access token made");
        Ok(access)
    }

    /// Keeps the access token a sign-in came with, so that the first request needs none
    /// made: `nonce` is the one the sign-in's refresh token was stored with.
    pub(crate) fn seed(
        &self,
        secret: &SecretRef,
        user: &PagerdutyUser,
        nonce: Vec<u8>,
        token: Secret,
        expires_at: Timestamp,
    ) {
        let of = signed(user, nonce);
        let access = AccessToken {
            token,
            expires_at,
            serial: self.next_serial(),
        };
        locked(&self.users).insert(secret.clone(), UserKept { of, access });
    }

    fn kept_user(&self, secret: &SecretRef, of: &Signed, now: Timestamp) -> Option<AccessToken> {
        locked(&self.users)
            .get(secret)
            .filter(|kept| {
                kept.of == *of && kept.access.expires_at.duration_since(now) > RENEW_MARGIN
            })
            .map(|kept| kept.access.clone())
    }

    /// PagerDuty refused the token `serial` of `secret` (`401`): it is dropped, so that the
    /// next request gets a new one, unless one of the secret's was dropped less than a minute
    /// ago. Whether it was.
    pub fn refused(&self, secret: &SecretRef, serial: u64) -> bool {
        let now = Timestamp::now();
        let mut dropped = locked(&self.dropped);
        if dropped
            .get(secret)
            .is_some_and(|at| now.duration_since(*at) < DROP_INTERVAL)
        {
            debug!(%secret, "PagerDuty refused a token; one was dropped less than a minute ago, and this one is kept");
            return false;
        }
        let mut found = false;
        locked(&self.apps).retain(|ask, token| {
            let refused = ask.secret == *secret && token.serial == serial;
            found |= refused;
            !refused
        });
        {
            let mut users = locked(&self.users);
            if users
                .get(secret)
                .is_some_and(|kept| kept.access.serial == serial)
            {
                users.remove(secret);
                found = true;
            }
        }
        if found {
            info!(%secret, "PagerDuty refused a token ProxyBox put in; the next request gets a new one");
            dropped.insert(secret.clone(), now);
        }
        found
    }

    /// Whether a token of `secret`'s is kept.
    #[cfg(test)]
    pub(crate) fn keeps(&self, secret: &SecretRef) -> bool {
        locked(&self.apps).keys().any(|ask| ask.secret == *secret)
            || locked(&self.users).contains_key(secret)
    }

    /// Forgets every token kept for `secret`, removed.
    pub fn forget(&self, secret: &SecretRef) {
        locked(&self.apps).retain(|ask, _| ask.secret != *secret);
        locked(&self.users).remove(secret);
        locked(&self.dropped).remove(secret);
    }

    /// Trades the code a sign-in brought for tokens, with the client secret, the PKCE
    /// `verifier` and the `redirect_uri` the sign-in was started with.
    pub(crate) async fn exchange_code(
        &self,
        app: &PagerdutyApp,
        client_secret: &Secret,
        code: &str,
        verifier: &Secret,
        redirect_uri: &str,
    ) -> Result<Tokens, PagerdutyError> {
        self.tokens(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("client_id", &app.client_id),
            ("client_secret", client_secret.expose()),
            ("code_verifier", verifier.expose()),
            ("redirect_uri", redirect_uri),
        ])
        .await
    }

    /// Asks the token endpoint with `form`.
    async fn tokens(&self, form: &[(&str, &str)]) -> Result<Tokens, PagerdutyError> {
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
        let (status, bytes) = self.send(form_post(&self.token_url(), form)).await?;
        refusal(status, &bytes)?;
        let answer: Answer =
            serde_json::from_slice(&bytes).map_err(|e| PagerdutyError::Answer(e.to_string()))?;
        Ok(Tokens {
            access_token: Secret::new(answer.access_token),
            expires_in: answer.expires_in,
            // An empty one renews nothing: as good as none.
            refresh_token: answer
                .refresh_token
                .filter(|token| !token.trim().is_empty())
                .map(Secret::new),
            scope: answer.scope,
            id_token: answer.id_token,
        })
    }

    /// Sends `request` to PagerDuty and reads the whole answer, within [`REQUEST_TIMEOUT`].
    async fn send(
        &self,
        request: http::Request<Full<Bytes>>,
    ) -> Result<(http::StatusCode, Bytes), PagerdutyError> {
        let exchange = async {
            let response = self
                .client
                .request(request)
                .await
                .map_err(|e| PagerdutyError::Transport(error_chain(&e)))?;
            let status = response.status();
            let bytes = response
                .into_body()
                .collect()
                .await
                .map_err(|e| PagerdutyError::Transport(error_chain(&e)))?
                .to_bytes();
            Ok::<_, PagerdutyError>((status, bytes))
        };
        tokio::time::timeout(REQUEST_TIMEOUT, exchange)
            .await
            .map_err(|_| {
                PagerdutyError::Transport(format!(
                    "no answer within {} seconds",
                    REQUEST_TIMEOUT.as_secs()
                ))
            })?
    }
}

/// Where the client secret of the App at `secret` is, while it is still `app`.
fn app_source_in(
    policy: &PersistentPolicy,
    secret: &SecretRef,
    app: &PagerdutyApp,
) -> Result<SecretSource, TokenError> {
    let spec = policy
        .definitions()
        .secret(&secret.owner, &secret.name)
        .ok_or_else(|| TokenError::App(format!("{secret} is gone")))?;
    match &spec.kind {
        SecretKind::PagerdutyApp(now) if now == app => Ok(spec.source.clone()),
        _ => Err(TokenError::Changed(secret.clone())),
    }
}

fn signed(user: &PagerdutyUser, nonce: Vec<u8>) -> Signed {
    Signed {
        client_id: user.client_id.clone(),
        subdomain: user.subdomain.clone(),
        region: user.region,
        user_id: user.user_id.clone(),
        nonce,
    }
}

/// The sign-in at `secret` as stored now, while it is `user` and the App it signed in through
/// is still that App: which it is, where its refresh token is, and where the App's client
/// secret is. Read without either.
fn current_in(
    policy: &PersistentPolicy,
    secret: &SecretRef,
    user: &PagerdutyUser,
) -> Result<(Signed, SecretSource, SecretSource), TokenError> {
    let definitions = policy.definitions();
    let spec = definitions
        .secret(&secret.owner, &secret.name)
        .ok_or_else(|| TokenError::sign_in(secret, format!("{secret} is gone")))?;
    let nonce = match (&spec.kind, &spec.source) {
        (SecretKind::PagerdutyUser(now), SecretSource::Stored { nonce, .. }) if now == user => {
            nonce.clone()
        }
        // Signed in again since the request was looked at.
        _ => return Err(TokenError::Changed(secret.clone())),
    };
    let app = definitions
        .secret(&user.app.owner, &user.app.name)
        .ok_or_else(|| {
            TokenError::sign_in(
                secret,
                format!("the App {} signed in through is gone", user.app),
            )
        })?;
    match &app.kind {
        SecretKind::PagerdutyApp(now) if user.signed_in_through(now) => {}
        _ => {
            return Err(TokenError::sign_in(
                secret,
                format!(
                    "{} is not the App {} signed in through any more",
                    user.app,
                    user.who()
                ),
            ));
        }
    }
    Ok((signed(user, nonce), spec.source.clone(), app.source.clone()))
}

/// What an answer refuses: an OAuth error, whatever the status, else any status that is no
/// success.
fn refusal(status: http::StatusCode, bytes: &[u8]) -> Result<(), PagerdutyError> {
    #[derive(Deserialize)]
    struct Error {
        error: String,
        #[serde(default)]
        error_description: Option<String>,
    }
    if let Ok(error) = serde_json::from_slice::<Error>(bytes) {
        return Err(PagerdutyError::OAuth {
            error: error.error,
            description: error.error_description,
        });
    }
    if !status.is_success() {
        return Err(PagerdutyError::Refused {
            status: status.as_u16(),
            detail: String::from_utf8_lossy(bytes).chars().take(200).collect(),
        });
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use axum::extract::State;
    use axum::routing::post;
    use axum::{Json, Router};
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use mondenkind_core::{Principal, UserId};
    use mondenkind_store::pagerduty::{PagerdutyAppConfig, PagerdutyUserConfig};
    use mondenkind_store::{Definitions, OwnedSecret, SecretSpec};
    use serde_json::{Value, json};

    use super::*;

    pub(crate) const CLIENT_ID: &str = "90b153bf-cfeb-4837-8b6a-864b7ff85656";
    pub(crate) const CLIENT_SECRET: &str = "pdcs-client-secret";
    pub(crate) const REDIRECT: &str = "http://127.0.0.1:8765/callback";

    /// A client of PagerDuty's for tests, reaching `base` plainly.
    pub(crate) fn test_pagerduty(base: String) -> Pagerduty {
        Pagerduty::new(crate::github::tests::tcp_origins())
            .unwrap()
            .with_base(base)
    }

    /// How the fake PagerDuty answers a code.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub(crate) enum Answer {
        /// Tokens for alice on acme, with the scopes asked for but `left_out`.
        #[default]
        Grant,
        /// An ID token of another account.
        OtherSubdomain,
        /// An ID token of the account in the other region.
        OtherRegion,
        /// An ID token for another client.
        OtherAudience,
        /// No ID token.
        NoIdToken,
        /// No refresh token.
        NoRefresh,
        /// An empty refresh token.
        EmptyRefresh,
        /// An OAuth error.
        Refuse,
    }

    /// Something done in the middle of a call to the fake PagerDuty.
    pub(crate) type Hook = Box<dyn FnOnce() + Send>;

    #[derive(Default)]
    pub(crate) struct Fake {
        pub(crate) answer: Mutex<Answer>,
        /// Scopes PagerDuty leaves out of what it grants.
        pub(crate) left_out: Mutex<Vec<String>>,
        /// How long the tokens last, in seconds; a day when not said.
        pub(crate) expires_in: Mutex<Option<u64>>,
        /// The form of every call to the token endpoint.
        pub(crate) calls: Mutex<Vec<HashMap<String, String>>>,
        /// The code challenge and scope each code was given for, by code.
        pub(crate) challenges: Mutex<HashMap<String, (String, String)>>,
        /// Codes handed out so far.
        pub(crate) codes: Mutex<u32>,
        /// Tokens made so far.
        pub(crate) made: Mutex<u32>,
        /// Refresh tokens are refused, as when the sign-in expired.
        pub(crate) refuse_refresh: Mutex<bool>,
        /// Renewals give an empty refresh token.
        pub(crate) empty_rotation: Mutex<bool>,
        /// Done while a renewal is under way, before PagerDuty answers it.
        pub(crate) during_renewal: Mutex<Option<Hook>>,
        /// Done while an App token is made, before PagerDuty answers.
        pub(crate) during_app: Mutex<Option<Hook>>,
        /// Done while a code is traded, before PagerDuty answers.
        pub(crate) during_exchange: Mutex<Option<Hook>>,
    }

    impl Fake {
        fn made(&self) -> u32 {
            let mut made = self.made.lock().unwrap();
            *made += 1;
            *made
        }

        /// The scopes granted for `asked`, space separated.
        fn granted(&self, asked: &str) -> String {
            let left_out = self.left_out.lock().unwrap().clone();
            asked
                .split(' ')
                .filter(|scope| !left_out.iter().any(|out| out == scope))
                .collect::<Vec<_>>()
                .join(" ")
        }

        fn expires_in(&self) -> u64 {
            self.expires_in.lock().unwrap().unwrap_or(86400)
        }

        /// The calls of `grant_type` so far.
        pub(crate) fn calls_of(&self, grant_type: &str) -> Vec<HashMap<String, String>> {
            self.calls
                .lock()
                .unwrap()
                .iter()
                .filter(|call| call["grant_type"] == grant_type)
                .cloned()
                .collect()
        }
    }

    /// An ID token as PagerDuty's token endpoint gives one, unsigned for the test's sake.
    pub(crate) fn id_token(claims: Value) -> String {
        let part = |value: &Value| URL_SAFE_NO_PAD.encode(value.to_string());
        format!(
            "{}.{}.c2ln",
            part(&json!({ "alg": "RS256", "kid": "k" })),
            part(&claims)
        )
    }

    fn oauth_error(error: &str) -> (http::StatusCode, Json<Value>) {
        (
            http::StatusCode::BAD_REQUEST,
            Json(json!({ "error": error, "error_description": "refused by the fake" })),
        )
    }

    async fn token(State(fake): State<Arc<Fake>>, body: Bytes) -> (http::StatusCode, Json<Value>) {
        let form: HashMap<String, String> = form_urlencoded::parse(&body).into_owned().collect();
        fake.calls.lock().unwrap().push(form.clone());
        if form.get("client_secret").map(String::as_str) != Some(CLIENT_SECRET) {
            return oauth_error("invalid_client");
        }
        match form["grant_type"].as_str() {
            "client_credentials" => {
                let during = fake.during_app.lock().unwrap().take();
                if let Some(during) = during {
                    during();
                }
                let n = fake.made();
                (
                    http::StatusCode::OK,
                    Json(json!({
                        "access_token": format!("pd-app-{n}"),
                        "token_type": "bearer",
                        "expires_in": fake.expires_in(),
                        "scope": fake.granted(&form["scope"]),
                    })),
                )
            }
            "refresh_token" => {
                if *fake.refuse_refresh.lock().unwrap() {
                    return oauth_error("invalid_grant");
                }
                let during = fake.during_renewal.lock().unwrap().take();
                if let Some(during) = during {
                    during();
                }
                let n = fake.made();
                let rotated = if *fake.empty_rotation.lock().unwrap() {
                    String::new()
                } else {
                    format!("pd-refresh-rotated-{n}")
                };
                (
                    http::StatusCode::OK,
                    Json(json!({
                        "access_token": format!("pd-user-{n}-from-{}", form["refresh_token"]),
                        "token_type": "bearer",
                        "expires_in": fake.expires_in(),
                        "refresh_token": rotated,
                        "scope": "openid incidents.read",
                    })),
                )
            }
            "authorization_code" => {
                let (challenge, asked) = fake.challenges.lock().unwrap()[&form["code"]].clone();
                // PKCE: the verifier is the one the challenge was made of.
                assert_eq!(
                    URL_SAFE_NO_PAD.encode(ring::digest::digest(
                        &ring::digest::SHA256,
                        form["code_verifier"].as_bytes()
                    )),
                    challenge
                );
                let during = fake.during_exchange.lock().unwrap().take();
                if let Some(during) = during {
                    during();
                }
                let answer = *fake.answer.lock().unwrap();
                if answer == Answer::Refuse {
                    return oauth_error("invalid_grant");
                }
                let (subdomain, api, aud_client) = match answer {
                    Answer::OtherSubdomain => ("other", "https://api.pagerduty.com", CLIENT_ID),
                    Answer::OtherRegion => ("acme", "https://api.eu.pagerduty.com", CLIENT_ID),
                    Answer::OtherAudience => ("acme", "https://api.pagerduty.com", "someone-else"),
                    _ => ("acme", "https://api.pagerduty.com", CLIENT_ID),
                };
                let mut body = json!({
                    "access_token": format!("pd-user-{}", form["code"]),
                    "token_type": "bearer",
                    "expires_in": fake.expires_in(),
                    "scope": fake.granted(&asked),
                    "refresh_token": format!("pd-refresh-{}", form["code"]),
                    "id_token": id_token(json!({
                        "iss": "https://app.pagerduty.com/global/oauth/anonymous",
                        "aud": [api, aud_client],
                        "sub": "alice@example.com",
                        "account_id": "P9JEHMK",
                        "user_id": "P8OGMIK",
                        "subdomain": subdomain,
                        "region": "UnitedStates",
                    })),
                });
                if answer == Answer::NoIdToken {
                    body.as_object_mut().unwrap().remove("id_token");
                }
                if answer == Answer::NoRefresh {
                    body.as_object_mut().unwrap().remove("refresh_token");
                }
                if answer == Answer::EmptyRefresh {
                    body["refresh_token"] = json!("");
                }
                (http::StatusCode::OK, Json(body))
            }
            other => panic!("grant_type {other}"),
        }
    }

    pub(crate) async fn fake_pagerduty() -> (Arc<Fake>, String) {
        let fake = Arc::new(Fake::default());
        let router = Router::new()
            .route("/oauth/token", post(token))
            .with_state(fake.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        (fake, format!("http://{address}"))
    }

    pub(crate) fn alice() -> UserId {
        UserId::new("alice").unwrap()
    }

    pub(crate) fn app_ref() -> SecretRef {
        "group:sre/pagerduty".parse().unwrap()
    }

    pub(crate) fn secret() -> SecretRef {
        "user:alice/pagerduty".parse().unwrap()
    }

    pub(crate) fn app() -> PagerdutyApp {
        PagerdutyApp::from_config(PagerdutyAppConfig {
            client_id: CLIENT_ID.into(),
            subdomain: "acme".into(),
            region: None,
            scopes: vec![
                "incidents.read".into(),
                "services.read".into(),
                "incidents.write".into(),
            ],
            redirect_uri: Some(REDIRECT.into()),
        })
        .unwrap()
    }

    pub(crate) fn user() -> PagerdutyUser {
        PagerdutyUser::from_config(PagerdutyUserConfig {
            app: app_ref().to_string(),
            client_id: CLIENT_ID.into(),
            subdomain: "acme".into(),
            region: "us".into(),
            account_id: "P9JEHMK".into(),
            user_id: "P8OGMIK".into(),
            sub: "alice@example.com".into(),
            scopes: vec!["incidents.read".into()],
        })
        .unwrap()
    }

    /// Stores `value` as `secret`, of `kind`, as alice.
    pub(crate) fn store(policy: &SharedPolicy, secret: &SecretRef, kind: SecretKind, value: &str) {
        let (nonce, sealed) = crate::secrets::test_vault().seal(secret, value);
        write(policy)
            .put_owned_secret(OwnedSecret {
                owner: secret.owner.clone(),
                name: secret.name.clone(),
                spec: SecretSpec {
                    kind,
                    source: SecretSource::Stored { nonce, sealed },
                    description: String::new(),
                    readable: false,
                },
                updated_at: Timestamp::now(),
                updated_by: alice(),
            })
            .unwrap();
    }

    /// The value stored as `secret`.
    pub(crate) fn stored_value(policy: &SharedPolicy, secret: &SecretRef) -> String {
        let policy = read(policy);
        let spec = crate::secrets::spec(&policy, secret).unwrap();
        crate::secrets::read_source(secret, &spec.source)
            .unwrap()
            .expose()
            .to_owned()
    }

    /// Definitions where alice is a member of `sre`, which keeps the App
    /// `group:sre/pagerduty`, and has signed in through it as `user:alice/pagerduty`.
    pub(crate) fn signed_in(mut definitions: Definitions) -> SharedPolicy {
        let sre = mondenkind_core::GroupId::new("sre").unwrap();
        definitions
            .attachments
            .entry(Principal::User(alice()))
            .or_default();
        definitions
            .attachments
            .entry(Principal::Group(sre.clone()))
            .or_default();
        definitions.members.entry(sre).or_default().insert(alice());
        let policy =
            crate::state::shared_in_memory_with(definitions.policy().unwrap(), definitions);
        store(
            &policy,
            &app_ref(),
            SecretKind::PagerdutyApp(app()),
            CLIENT_SECRET,
        );
        store(
            &policy,
            &secret(),
            SecretKind::PagerdutyUser(user()),
            "pd-refresh-0",
        );
        policy
    }

    async fn pagerduty_with_alice() -> (Arc<Pagerduty>, Arc<Fake>, SharedPolicy) {
        crate::secrets::test_vault();
        let (fake, base) = fake_pagerduty().await;
        (
            Arc::new(test_pagerduty(base)),
            fake,
            signed_in(Definitions::default()),
        )
    }

    fn scopes(names: &[&str]) -> Vec<String> {
        names.iter().map(|s| (*s).to_owned()).collect()
    }

    #[tokio::test]
    async fn an_app_token_asks_for_the_account_and_is_made_once_for_requests_at_once() {
        let (pagerduty, fake, policy) = pagerduty_with_alice().await;
        let asked = scopes(&["services.read", "incidents.read"]);
        let (secret_ref, app_now) = (app_ref(), app());
        let (first, second) = tokio::join!(
            pagerduty.app_token(&policy, &secret_ref, &app_now, &asked),
            pagerduty.app_token(&policy, &secret_ref, &app_now, &asked)
        );
        let first = first.unwrap();
        assert_eq!(first.token.expose(), "pd-app-1");
        assert_eq!(second.unwrap(), first);
        assert!(first.expires_at > Timestamp::now() + SignedDuration::from_hours(23));
        let calls = fake.calls_of("client_credentials");
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0]["client_id"], CLIENT_ID);
        assert_eq!(calls[0]["client_secret"], CLIENT_SECRET);
        assert_eq!(
            calls[0]["scope"],
            "as_account-us.acme incidents.read services.read"
        );
        // Kept, in any order of the same scopes; other scopes are another ask.
        let again = pagerduty
            .app_token(
                &policy,
                &app_ref(),
                &app(),
                &scopes(&["incidents.read", "services.read"]),
            )
            .await
            .unwrap();
        assert_eq!(again, first);
        let other = pagerduty
            .app_token(&policy, &app_ref(), &app(), &scopes(&["incidents.read"]))
            .await
            .unwrap();
        assert_eq!(other.token.expose(), "pd-app-2");
        assert_eq!(fake.calls_of("client_credentials").len(), 2);
    }

    #[tokio::test]
    async fn an_app_token_is_kept_until_five_minutes_before_it_expires() {
        let (pagerduty, fake, policy) = pagerduty_with_alice().await;
        let asked = scopes(&["incidents.read"]);
        let first = pagerduty
            .app_token(&policy, &app_ref(), &app(), &asked)
            .await
            .unwrap();
        let ask = |pagerduty: &Pagerduty| locked(&pagerduty.apps).keys().next().unwrap().clone();
        let key = ask(&pagerduty);
        // Six minutes left: still kept.
        locked(&pagerduty.apps).get_mut(&key).unwrap().expires_at =
            Timestamp::now() + SignedDuration::from_mins(6);
        let kept = pagerduty
            .app_token(&policy, &app_ref(), &app(), &asked)
            .await
            .unwrap();
        assert_eq!(kept.token, first.token);
        assert_eq!(fake.calls_of("client_credentials").len(), 1);
        // Four: made again.
        locked(&pagerduty.apps).get_mut(&key).unwrap().expires_at =
            Timestamp::now() + SignedDuration::from_mins(4);
        let renewed = pagerduty
            .app_token(&policy, &app_ref(), &app(), &asked)
            .await
            .unwrap();
        assert_eq!(renewed.token.expose(), "pd-app-2");
        // When PagerDuty does not say how long, an hour.
        *fake.expires_in.lock().unwrap() = Some(3600);
        pagerduty.forget(&app_ref());
        let hour = pagerduty
            .app_token(&policy, &app_ref(), &app(), &asked)
            .await
            .unwrap();
        assert!(hour.expires_at < Timestamp::now() + SignedDuration::from_mins(61));
    }

    #[tokio::test]
    async fn an_app_token_without_every_scope_asked_for_is_not_used() {
        let (pagerduty, fake, policy) = pagerduty_with_alice().await;
        *fake.left_out.lock().unwrap() = vec!["services.read".to_owned()];
        let error = pagerduty
            .app_token(
                &policy,
                &app_ref(),
                &app(),
                &scopes(&["incidents.read", "services.read"]),
            )
            .await
            .unwrap_err();
        assert!(matches!(error, TokenError::Missing(ref missing) if missing == &["services.read"]));
        assert!(
            error
                .to_string()
                .starts_with("PagerDuty did not grant services.read;"),
            "{error}"
        );
        assert!(locked(&pagerduty.apps).is_empty());
        assert_eq!(missing(&scopes(&["a", "b"]), None), ["a", "b"]);
    }

    #[tokio::test]
    async fn an_app_token_without_the_apps_account_is_not_used() {
        let (pagerduty, fake, policy) = pagerduty_with_alice().await;
        *fake.left_out.lock().unwrap() = vec!["as_account-us.acme".to_owned()];
        let error = pagerduty
            .app_token(&policy, &app_ref(), &app(), &scopes(&["incidents.read"]))
            .await
            .unwrap_err();
        assert!(
            matches!(error, TokenError::Account(ref account) if account == "as_account-us.acme"),
            "{error}"
        );
        assert!(
            error
                .to_string()
                .starts_with("PagerDuty did not grant the App's account (as_account-us.acme)"),
            "{error}"
        );
        assert!(locked(&pagerduty.apps).is_empty());
    }

    #[tokio::test]
    async fn an_empty_refresh_token_does_not_take_the_stored_ones_place() {
        let (pagerduty, fake, policy) = pagerduty_with_alice().await;
        *fake.empty_rotation.lock().unwrap() = true;
        let token = pagerduty
            .user_token(&policy, &secret(), &user())
            .await
            .unwrap();
        assert_eq!(token.token.expose(), "pd-user-1-from-pd-refresh-0");
        assert_eq!(stored_value(&policy, &secret()), "pd-refresh-0");
        // Kept, for the refresh token as stored.
        assert_eq!(
            pagerduty
                .user_token(&policy, &secret(), &user())
                .await
                .unwrap(),
            token
        );
    }

    #[tokio::test]
    async fn an_app_replaced_while_its_token_is_made_does_not_get_it() {
        let (pagerduty, fake, policy) = pagerduty_with_alice().await;
        let during = policy.clone();
        *fake.during_app.lock().unwrap() = Some(Box::new(move || {
            store(
                &during,
                &app_ref(),
                SecretKind::PagerdutyApp(app()),
                CLIENT_SECRET,
            );
        }));
        let error = pagerduty
            .app_token(&policy, &app_ref(), &app(), &scopes(&["incidents.read"]))
            .await
            .unwrap_err();
        assert!(matches!(error, TokenError::Changed(_)), "{error}");
        assert!(locked(&pagerduty.apps).is_empty());
        // The App as stored now gets one of its own; another App's definition gets none.
        assert_eq!(
            pagerduty
                .app_token(&policy, &app_ref(), &app(), &scopes(&["incidents.read"]))
                .await
                .unwrap()
                .token
                .expose(),
            "pd-app-2"
        );
        let other = PagerdutyApp {
            subdomain: "other".into(),
            ..app()
        };
        assert!(matches!(
            pagerduty
                .app_token(&policy, &app_ref(), &other, &scopes(&["incidents.read"]))
                .await
                .unwrap_err(),
            TokenError::Changed(_)
        ));
    }

    #[tokio::test]
    async fn a_refused_token_is_dropped_at_most_once_a_minute() {
        let (pagerduty, fake, policy) = pagerduty_with_alice().await;
        let asked = scopes(&["incidents.read"]);
        let first = pagerduty
            .app_token(&policy, &app_ref(), &app(), &asked)
            .await
            .unwrap();
        // A token that is not the one kept drops nothing.
        assert!(!pagerduty.refused(&app_ref(), first.serial + 100));
        assert!(pagerduty.refused(&app_ref(), first.serial));
        let second = pagerduty
            .app_token(&policy, &app_ref(), &app(), &asked)
            .await
            .unwrap();
        assert_eq!(second.token.expose(), "pd-app-2");
        // Refused again within the minute: kept.
        assert!(!pagerduty.refused(&app_ref(), second.serial));
        assert_eq!(
            pagerduty
                .app_token(&policy, &app_ref(), &app(), &asked)
                .await
                .unwrap(),
            second
        );
        // A minute on, dropped again.
        locked(&pagerduty.dropped)
            .insert(app_ref(), Timestamp::now() - SignedDuration::from_secs(61));
        assert!(pagerduty.refused(&app_ref(), second.serial));
        assert_eq!(fake.calls_of("client_credentials").len(), 2);

        // A sign-in's token likewise, on a clock of its own.
        let token = pagerduty
            .user_token(&policy, &secret(), &user())
            .await
            .unwrap();
        assert!(pagerduty.refused(&secret(), token.serial));
        let again = pagerduty
            .user_token(&policy, &secret(), &user())
            .await
            .unwrap();
        assert_ne!(again.token, token.token);
        assert!(!pagerduty.refused(&secret(), again.serial));
    }

    #[tokio::test]
    async fn a_sign_ins_token_is_made_from_its_refresh_token_whose_successor_is_stored() {
        let (pagerduty, fake, policy) = pagerduty_with_alice().await;
        let (secret_ref, user_now) = (secret(), user());
        let (first, second) = tokio::join!(
            pagerduty.user_token(&policy, &secret_ref, &user_now),
            pagerduty.user_token(&policy, &secret_ref, &user_now)
        );
        let first = first.unwrap();
        assert_eq!(first.token.expose(), "pd-user-1-from-pd-refresh-0");
        assert_eq!(second.unwrap(), first);
        let calls = fake.calls_of("refresh_token");
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0]["refresh_token"], "pd-refresh-0");
        assert_eq!(calls[0]["client_id"], CLIENT_ID);
        assert_eq!(calls[0]["client_secret"], CLIENT_SECRET);
        // The new refresh token is stored, and the token kept for it.
        assert_eq!(stored_value(&policy, &secret()), "pd-refresh-rotated-1");
        assert_eq!(
            pagerduty
                .user_token(&policy, &secret(), &user())
                .await
                .unwrap(),
            first
        );
        // The next is made from the new one.
        locked(&pagerduty.users)
            .get_mut(&secret())
            .unwrap()
            .access
            .expires_at = Timestamp::now() + SignedDuration::from_mins(4);
        let renewed = pagerduty
            .user_token(&policy, &secret(), &user())
            .await
            .unwrap();
        assert_eq!(
            renewed.token.expose(),
            "pd-user-2-from-pd-refresh-rotated-1"
        );
        assert_eq!(stored_value(&policy, &secret()), "pd-refresh-rotated-2");
    }

    #[tokio::test]
    async fn a_refused_sign_in_says_to_sign_in_again_as_it_was_and_not_why_it_ended() {
        let (pagerduty, fake, policy) = pagerduty_with_alice().await;
        // invalid_grant, as for a sign-in revoked with the App's Revoke All Tokens and for
        // one that lapsed alike.
        *fake.refuse_refresh.lock().unwrap() = true;
        let error = pagerduty
            .user_token(&policy, &secret(), &user())
            .await
            .unwrap_err();
        // The command to run: through the App signed in through, for what PagerDuty allowed
        // (incidents.read alone, of the App's three), so that no more is asked for.
        assert_eq!(
            error.to_string(),
            "PagerDuty no longer accepts the sign-in, which was revoked or has expired; sign in again: mondenkind user pagerduty login --app group:sre/pagerduty --scope incidents.read"
        );
        // A sign-in stored under another name than the default is signed in again under it.
        // What ProxyBox asks for by itself, were it kept among the scopes, is left out: the
        // sign-in refuses it as a --scope.
        let work: SecretRef = "user:alice/pagerduty-work".parse().unwrap();
        let worker = PagerdutyUser {
            scopes: scopes(&[
                "openid",
                "incidents.read",
                "services.read",
                "as_account-us.acme",
            ]),
            ..user()
        };
        store(
            &policy,
            &work,
            SecretKind::PagerdutyUser(worker.clone()),
            "pd-refresh-work",
        );
        let error = pagerduty
            .user_token(&policy, &work, &worker)
            .await
            .unwrap_err();
        let TokenError::SignIn { again, .. } = &error else {
            panic!("{error}");
        };
        assert_eq!(
            again,
            "mondenkind user pagerduty login --app group:sre/pagerduty --scope incidents.read --scope services.read --name pagerduty-work"
        );
        // The sign-in takes those scopes as they are.
        let asked: Vec<String> = again
            .split(" --scope ")
            .skip(1)
            .map(|rest| rest.split(' ').next().unwrap().to_owned())
            .collect();
        assert_eq!(
            crate::pagerduty_login::scopes_to_ask(&app(), &asked, false).unwrap(),
            ["incidents.read", "services.read"]
        );
    }

    #[tokio::test]
    async fn a_refused_sign_in_allowed_no_scope_leaves_the_scopes_to_the_person() {
        let (pagerduty, fake, policy) = pagerduty_with_alice().await;
        *fake.refuse_refresh.lock().unwrap() = true;
        // PagerDuty allowed openid alone: no permission scope was kept. A command without
        // --scope would ask for every one of the App's.
        let empty = PagerdutyUser {
            scopes: scopes(&["openid"]),
            ..user()
        };
        store(
            &policy,
            &secret(),
            SecretKind::PagerdutyUser(empty.clone()),
            "pd-refresh-empty",
        );
        let error = pagerduty
            .user_token(&policy, &secret(), &empty)
            .await
            .unwrap_err();
        let TokenError::SignIn { again, .. } = &error else {
            panic!("{error}");
        };
        assert_eq!(
            again,
            "mondenkind user pagerduty login --app group:sre/pagerduty --scope <scope>"
        );
    }

    #[tokio::test]
    async fn a_new_refresh_token_stored_is_said_in_the_log_at_info() {
        use crate::warpgate_sync::tests::Written;
        let (pagerduty, fake, policy) = pagerduty_with_alice().await;
        // The log as ProxyBox writes it with RUST_LOG=info. All of this test is on one
        // thread, the fake PagerDuty included.
        let written = Written::default();
        let log = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .with_writer(written.clone())
            .finish();
        let logging = tracing::subscriber::set_default(log);
        pagerduty
            .user_token(&policy, &secret(), &user())
            .await
            .unwrap();
        // Renewed again, PagerDuty giving no new refresh token this time: nothing is stored,
        // and nothing said of it.
        locked(&pagerduty.users)
            .get_mut(&secret())
            .unwrap()
            .access
            .expires_at = Timestamp::now() + SignedDuration::from_mins(4);
        *fake.empty_rotation.lock().unwrap() = true;
        pagerduty
            .user_token(&policy, &secret(), &user())
            .await
            .unwrap();
        drop(logging);
        assert_eq!(stored_value(&policy, &secret()), "pd-refresh-rotated-1");
        let written = written.text();
        let renewed: Vec<&str> = written
            .lines()
            .filter(|line| line.contains("refresh token renewed"))
            .collect();
        assert_eq!(renewed.len(), 1, "{written}");
        assert!(renewed[0].contains(" INFO "), "{written}");
        assert!(
            renewed[0].contains("secret=user:alice/pagerduty"),
            "{written}"
        );
        assert!(
            renewed[0].contains("alice@example.com on acme"),
            "{written}"
        );
        // No refresh token is ever in the log, the old nor the new.
        assert!(!written.contains("pd-refresh-"), "{written}");
    }

    #[tokio::test]
    async fn a_sign_in_serves_only_while_its_app_is_that_app() {
        let (pagerduty, fake, policy) = pagerduty_with_alice().await;
        pagerduty
            .user_token(&policy, &secret(), &user())
            .await
            .unwrap();
        // The App's secret is stored over with another client: nothing of the sign-in goes
        // anywhere, the token kept included.
        store(
            &policy,
            &app_ref(),
            SecretKind::PagerdutyApp(PagerdutyApp {
                client_id: "another-client".into(),
                ..app()
            }),
            CLIENT_SECRET,
        );
        let error = pagerduty
            .user_token(&policy, &secret(), &user())
            .await
            .unwrap_err();
        // Which App to sign in through now is the person's to choose.
        assert_eq!(
            error.to_string(),
            "group:sre/pagerduty is not the App alice@example.com on acme signed in through any more; sign in again: mondenkind user pagerduty login --app <owner/name>"
        );
        // Nor while it is of another region.
        store(
            &policy,
            &app_ref(),
            SecretKind::PagerdutyApp(PagerdutyApp {
                region: Region::Eu,
                ..app()
            }),
            CLIENT_SECRET,
        );
        assert!(
            pagerduty
                .user_token(&policy, &secret(), &user())
                .await
                .is_err()
        );
        // Nor once it is gone; again the App is the person's to choose.
        assert!(
            write(&policy)
                .delete_owned_secret(
                    &app_ref().owner,
                    &app_ref().name,
                    &alice(),
                    Timestamp::now()
                )
                .unwrap()
        );
        assert_eq!(
            pagerduty
                .user_token(&policy, &secret(), &user())
                .await
                .unwrap_err()
                .to_string(),
            "the App group:sre/pagerduty signed in through is gone; sign in again: mondenkind user pagerduty login --app <owner/name>"
        );
        assert_eq!(fake.calls_of("refresh_token").len(), 1);
    }

    #[tokio::test]
    async fn a_token_made_while_the_sign_in_changed_is_not_used() {
        let (pagerduty, fake, policy) = pagerduty_with_alice().await;
        let during = policy.clone();
        *fake.during_renewal.lock().unwrap() = Some(Box::new(move || {
            store(
                &during,
                &secret(),
                SecretKind::PagerdutyUser(user()),
                "pd-refresh-new",
            );
        }));
        let error = pagerduty
            .user_token(&policy, &secret(), &user())
            .await
            .unwrap_err();
        assert!(matches!(error, TokenError::Changed(_)), "{error}");
        assert!(locked(&pagerduty.users).is_empty());
        // The sign-in stored meanwhile keeps its own refresh token.
        assert_eq!(stored_value(&policy, &secret()), "pd-refresh-new");
    }

    #[tokio::test]
    async fn the_token_a_sign_in_came_with_serves_first_and_forgetting_drops_it() {
        let (pagerduty, fake, policy) = pagerduty_with_alice().await;
        let nonce = match &crate::secrets::spec(&read(&policy), &secret())
            .unwrap()
            .source
        {
            SecretSource::Stored { nonce, .. } => nonce.clone(),
            other => panic!("{other:?}"),
        };
        pagerduty.seed(
            &secret(),
            &user(),
            nonce,
            Secret::new("pd-seeded".into()),
            Timestamp::now() + SignedDuration::from_hours(24),
        );
        let token = pagerduty
            .user_token(&policy, &secret(), &user())
            .await
            .unwrap();
        assert_eq!(token.token.expose(), "pd-seeded");
        assert!(fake.calls.lock().unwrap().is_empty());
        pagerduty
            .app_token(&policy, &app_ref(), &app(), &scopes(&["incidents.read"]))
            .await
            .unwrap();
        pagerduty.forget(&secret());
        assert!(locked(&pagerduty.users).is_empty());
        assert_eq!(locked(&pagerduty.apps).len(), 1);
        pagerduty.forget(&app_ref());
        assert!(locked(&pagerduty.apps).is_empty());
    }

    #[test]
    fn oauth_errors_are_given_as_pagerduty_gave_them() {
        let refused = |status: u16, body: &str| {
            refusal(http::StatusCode::from_u16(status).unwrap(), body.as_bytes())
                .unwrap_err()
                .to_string()
        };
        assert_eq!(
            refused(400, r#"{"error":"invalid_scope","error_description":"no"}"#),
            "PagerDuty said invalid_scope: no"
        );
        assert_eq!(
            refused(502, "<html>bad gateway</html>"),
            "PagerDuty answered 502: <html>bad gateway</html>"
        );
        assert!(refusal(http::StatusCode::OK, br#"{"access_token":"x"}"#).is_ok());
    }
}
