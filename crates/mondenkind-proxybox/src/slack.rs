//! Slack's OAuth methods, as ProxyBox calls them for the people signed in through a
//! `slack-oauth-app` (`slack-user`): trading a sign-in's code for a user token
//! (`oauth.v2.access`), renewing one with token rotation, and revoking one (`auth.revoke`).
//! The client secret and the refresh tokens never leave ProxyBox.
//!
//! A user token without rotation lasts until it is revoked, and is the sign-in's stored value:
//! it is put into requests as it is, and needs nothing of the app's. With token rotation, the
//! stored value is the refresh token, and the user tokens made from it last twelve hours. They
//! are kept in memory alone, until five minutes before they expire, and made one at a time for
//! a sign-in; none is given, the one kept neither, once the app signed in through is gone or
//! another app. Slack's refresh tokens serve once: each renewal stores the one Slack gives with
//! it in place of the one used.
//!
//! Slack answers its methods `200` with `"ok": false` and the error's name, not with an HTTP
//! status, and a request with a token it refuses is answered so too. So no token is dropped on
//! an answer, as PagerDuty's are; a user token Slack stopped taking is the sign-in's end, which
//! the person sees in the answer.
//!
//! Nothing of what Slack answers is repeated but an error's name among those Slack documents
//! ([`KNOWN_ERRORS`]) and an HTTP status: an answer may hold what it was sent, the client
//! secret or a token, and the errors go to environments, to the log and to the CLI.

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
use mondenkind_store::slack::{SlackOauthApp, SlackUser};
use mondenkind_store::{SecretKind, SecretSource};
use serde::Deserialize;
use tracing::{info, warn};

use crate::oauth::form_post;
use crate::secrets::Secret;
use crate::state::{PersistentPolicy, SharedPolicy, read, write};

/// Where people are sent to sign in, with the sign-in's parameters.
pub const AUTHORIZATION_URL: &str = "https://slack.com/oauth/v2/authorize";
/// Where Slack's methods are.
const API_URL: &str = "https://slack.com/api";
/// How long Slack has to answer. Past it the call fails, rather than hang on a connection
/// that is going nowhere.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// A kept user token is replaced when less than this remains.
const RENEW_MARGIN: SignedDuration = SignedDuration::from_mins(5);
/// How long a rotating user token is taken to last when Slack does not say: the twelve hours
/// Slack gives every one.
const TOKEN_LIFETIME: SignedDuration = SignedDuration::from_hours(12);
/// Why a sign-in whose refresh token Slack refuses cannot serve.
const SIGN_IN_REFUSED: &str =
    "Slack no longer accepts the sign-in, which was revoked or has expired";
/// The errors Slack answers a token with that no longer works, whatever ended it. Not
/// `invalid_auth`, which Slack answers a request from an address it does not take too.
const TOKEN_ENDED: [&str; 4] = [
    "token_revoked",
    "token_expired",
    "account_inactive",
    "invalid_refresh_token",
];
/// The error Slack answers a token with that no longer works and a request from an address it
/// does not take alike: which it was is not said.
const UNAUTHENTICATED: &str = "invalid_auth";
/// The errors `auth.revoke` answers a token with that is ended already. Not `invalid_auth`,
/// which Slack answers a token from an address it does not take too, nor `account_inactive`,
/// which is of a person or workspace deactivated, who may come back.
const ALREADY_ENDED: [&str; 2] = ["token_revoked", "token_expired"];
/// The errors Slack's documents name for `oauth.v2.access` and `auth.revoke`, and those every
/// method may answer: the only words of Slack's that are repeated.
pub(crate) const KNOWN_ERRORS: [&str; 46] = [
    "access_denied",
    "accesslimited",
    "account_inactive",
    "bad_client_secret",
    "bad_redirect_uri",
    "cannot_install_an_org_installed_app",
    "code_already_used",
    "deprecated_endpoint",
    "ekm_access_denied",
    "enterprise_is_restricted",
    "fatal_error",
    "internal_error",
    "invalid_arg_name",
    "invalid_arguments",
    "invalid_array_arg",
    "invalid_auth",
    "invalid_charset",
    "invalid_client_id",
    "invalid_code",
    "invalid_form_data",
    "invalid_grant_type",
    "invalid_post_type",
    "invalid_refresh_token",
    "invalid_scope",
    "invalid_team_for_non_distributed_app",
    "method_deprecated",
    "missing_argument",
    "missing_post_type",
    "missing_scope",
    "no_permission",
    "no_scopes",
    "not_allowed_token_type",
    "not_authed",
    "not_bearer_token",
    "oauth_authorization_url_mismatch",
    "org_login_required",
    "preview_feature_not_available",
    "ratelimited",
    "request_timeout",
    "service_unavailable",
    "team_access_not_granted",
    "team_added_to_org",
    "token_expired",
    "token_revoked",
    "two_factor_setup_required",
    "unapproved_app",
];

#[derive(Debug, thiserror::Error)]
pub enum SlackError {
    #[error("TLS configuration for Slack: {0}")]
    Tls(rustls::Error),
    /// Of the connection: what the HTTP client says, never what Slack sent.
    #[error("Slack did not answer: {0}")]
    Transport(String),
    /// A method's error, as Slack named it (`invalid_code`), one of [`KNOWN_ERRORS`].
    #[error("Slack said {error}")]
    Api { error: &'static str },
    /// A method's error of another name, which is not repeated.
    #[error("Slack refused it, with an error ProxyBox does not know")]
    Unknown,
    /// An HTTP status other than success; what came with it is not repeated.
    #[error("Slack answered {status}")]
    Refused { status: u16 },
    /// An answer that is not what was expected; what it holds is not repeated.
    #[error("Slack's answer could not be read: {0}")]
    Answer(&'static str),
}

impl SlackError {
    /// The error of the name Slack gave, said only when Slack documents it.
    fn named(error: Option<&str>) -> Self {
        match error.and_then(|error| KNOWN_ERRORS.iter().find(|known| **known == error)) {
            Some(error) => SlackError::Api { error },
            None => SlackError::Unknown,
        }
    }

    /// Whether Slack said the token it was called with works no more.
    pub(crate) fn token_ended(&self) -> bool {
        matches!(self, SlackError::Api { error } if TOKEN_ENDED.contains(error))
    }

    /// Whether Slack said the token it was called with cannot be taken, which may be so of a
    /// token that works no more and of a request from an address Slack does not take alike.
    fn unauthenticated(&self) -> bool {
        matches!(self, SlackError::Api { error } if *error == UNAUTHENTICATED)
    }

    /// Whether `auth.revoke` said the token is ended already.
    fn already_ended(&self) -> bool {
        matches!(self, SlackError::Api { error } if ALREADY_ENDED.contains(error))
    }
}

/// What an answer that is not JSON of the expected shape is said to be.
const NOT_READ: &str = "it is not what the method answers";

/// Why no user token could be put in for a sign-in.
#[derive(Debug, thiserror::Error)]
pub enum TokenError {
    /// The sign-in cannot serve any more; `again` signs in again as it.
    #[error("{reason}; sign in again: {again}")]
    SignIn { reason: String, again: String },
    /// Slack refused the sign-in's refresh token with `invalid_auth`, which is so of a sign-in
    /// that ended and of a request from an address Slack does not take alike; `again` signs in
    /// again as it, should it have ended.
    #[error(
        "Slack said invalid_auth to the sign-in's refresh token, which it says of a sign-in revoked or expired, and of a request from an address it does not take; should the sign-in have ended, sign in again: {again}"
    )]
    Unauthenticated { again: String },
    /// The value could not be read.
    #[error("{0}")]
    Value(String),
    /// The sign-in changed while its user token was being made: what was made is not its.
    #[error("{0} changed while its user token was made; send the request again")]
    Changed(SecretRef),
    #[error(transparent)]
    Slack(#[from] SlackError),
}

impl TokenError {
    /// The sign-in at `secret` cannot serve for `reason`. Its app may not serve either
    /// (gone, another app now, its client secret unreadable), so which app to sign in
    /// through is left to the person.
    fn sign_in(secret: &SecretRef, reason: impl Into<String>) -> Self {
        Self::SignIn {
            reason: reason.into(),
            again: sign_in_again(secret, "<owner/name>"),
        }
    }

    /// Slack refused the refresh token of the sign-in at `secret`, of `user`, whose app is
    /// still the app it signed in through: signing in again is through that app.
    fn refused(secret: &SecretRef, user: &SlackUser) -> Self {
        Self::SignIn {
            reason: SIGN_IN_REFUSED.to_owned(),
            again: sign_in_again(secret, &user.app.to_string()),
        }
    }

    /// Slack refused the refresh token of the sign-in at `secret`, of `user`, with
    /// `invalid_auth`: not said to have ended, which it may not have.
    fn unauthenticated(secret: &SecretRef, user: &SlackUser) -> Self {
        Self::Unauthenticated {
            again: sign_in_again(secret, &user.app.to_string()),
        }
    }
}

/// The command that signs in again as the sign-in at `secret`, through `app`, under the
/// sign-in's name where that is not the one a sign-in gets by default.
pub(crate) fn sign_in_again(secret: &SecretRef, app: &str) -> String {
    let mut command = format!("mondenkind user slack login --app {app}");
    if secret.name.as_str() != crate::slack_login::DEFAULT_NAME {
        command.push_str(&format!(" --name {}", secret.name));
    }
    command
}

/// Which sign-in: who, where, through which app, and its value as stored (the nonce is new
/// at every store). A sign-in stored again never gets the user tokens of the one before.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Signed {
    client_id: String,
    user_id: String,
    team_id: Option<String>,
    enterprise_id: Option<String>,
    nonce: Vec<u8>,
}

fn signed(user: &SlackUser, nonce: Vec<u8>) -> Signed {
    Signed {
        client_id: user.client_id.clone(),
        user_id: user.user_id.clone(),
        team_id: user.team_id.clone(),
        enterprise_id: user.enterprise_id.clone(),
        nonce,
    }
}

/// A rotating sign-in's user token, for the sign-in it is of.
#[derive(Clone)]
struct Kept {
    of: Signed,
    token: Secret,
    expires_at: Timestamp,
}

/// What `oauth.v2.access` gives for a person: their user token, and who and where they are.
pub(crate) struct Exchanged {
    pub user_id: String,
    pub team_id: Option<String>,
    pub team_name: Option<String>,
    pub enterprise_id: Option<String>,
    pub access_token: Secret,
    /// The user token's scopes, comma separated.
    pub scope: Option<String>,
    /// With token rotation: the refresh token, and how long `access_token` lasts.
    pub refresh_token: Option<Secret>,
    pub expires_in: Option<u64>,
}

impl Exchanged {
    /// When `access_token` stops being taken, for an answer to a call made at `now`.
    pub(crate) fn expires_at(&self, now: Timestamp) -> Timestamp {
        expires_at(self.expires_in, now)
    }
}

fn expires_at(expires_in: Option<u64>, now: Timestamp) -> Timestamp {
    now + expires_in
        .and_then(|s| i64::try_from(s).ok())
        .map_or(TOKEN_LIFETIME, SignedDuration::from_secs)
}

/// Whether `id` is as Slack's IDs of people, workspaces and organizations are: `U0123ABCDE`.
fn is_slack_id(id: &str) -> bool {
    (1..=32).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

/// Whether `scope` is as Slack's scopes are: `search:read`.
fn is_scope(scope: &str) -> bool {
    (1..=64).contains(&scope.len())
        && scope
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.:-".contains(&b))
}

/// The scopes of `asked` that `scope` (comma separated, as Slack gives them) leaves out.
pub(crate) fn missing(asked: &[String], scope: Option<&str>) -> Vec<String> {
    let granted = scopes_of(scope);
    asked
        .iter()
        .filter(|asked| !granted.contains(asked))
        .cloned()
        .collect()
}

/// The scopes Slack gave, from a comma separated list.
pub(crate) fn scopes_of(scope: Option<&str>) -> Vec<String> {
    scope
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|scope| !scope.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Talks to Slack's OAuth methods, and keeps the user tokens of rotating sign-ins.
pub struct Slack {
    client: OriginClient<Arc<dyn OriginDialer>, Full<Bytes>>,
    /// Where Slack's methods are instead, `{base}/api/<method>`; for tests.
    base_override: Option<String>,
    /// Each rotating sign-in's user token.
    users: Mutex<HashMap<SecretRef, Kept>>,
    /// One renewal at a time for each sign-in.
    renewing: Mutex<HashMap<SecretRef, Arc<tokio::sync::Mutex<()>>>>,
}

impl std::fmt::Debug for Slack {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Slack")
            .field("base_override", &self.base_override)
            .finish_non_exhaustive()
    }
}

fn locked<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

impl Slack {
    /// Talks to Slack through `origins`, the host's network, as the GitHub minter does.
    pub fn new(origins: Arc<dyn OriginDialer>) -> Result<Self, SlackError> {
        let tls = upstream_tls_config().map_err(SlackError::Tls)?;
        Ok(Self {
            client: origin_client(origins, tls),
            base_override: None,
            users: Mutex::new(HashMap::new()),
            renewing: Mutex::new(HashMap::new()),
        })
    }

    /// Talks to `base` instead of Slack; for tests. No trailing slash.
    pub fn with_base(mut self, base: impl Into<String>) -> Self {
        self.base_override = Some(base.into());
        self
    }

    fn method_url(&self, method: &str) -> String {
        match &self.base_override {
            Some(base) => format!("{base}/api/{method}"),
            None => format!("{API_URL}/{method}"),
        }
    }

    /// A user token acting as the person `secret`'s sign-in `user` is of: the stored one, or
    /// with token rotation the one kept, else one made from the refresh token, whose
    /// successor takes its place. None while the sign-in at `secret` is another one now, nor,
    /// with token rotation, while the app signed in through is not that app any more: the
    /// token kept is not given then either, nor one made while the app went.
    pub async fn user_token(
        &self,
        policy: &SharedPolicy,
        secret: &SecretRef,
        user: &SlackUser,
    ) -> Result<Secret, TokenError> {
        if !user.rotating {
            let (_, source) = current_in(&read(policy), secret, user)?;
            return crate::secrets::read_source(secret, &source)
                .map_err(|e| TokenError::Value(e.to_string()));
        }
        let (of, _, _) = rotating_in(&read(policy), secret, user)?;
        if let Some(token) = self.kept(secret, &of, Timestamp::now()) {
            return Ok(token);
        }
        let lock = locked(&self.renewing)
            .entry(secret.clone())
            .or_default()
            .clone();
        let _renewing = lock.lock().await;
        // Made while this waited, or the sign-in or its app changed meanwhile.
        let (of, refresh, app_source) = rotating_in(&read(policy), secret, user)?;
        if let Some(token) = self.kept(secret, &of, Timestamp::now()) {
            return Ok(token);
        }
        let client_secret = crate::secrets::read_source(&user.app, &app_source)
            .map_err(|e| TokenError::sign_in(secret, e.to_string()))?;
        let refresh = crate::secrets::read_source(secret, &refresh)
            .map_err(|e| TokenError::Value(e.to_string()))?;
        let asked_at = Timestamp::now();
        let renewed = self
            .renew(&user.client_id, &client_secret, &refresh)
            .await
            .map_err(|error| {
                if error.token_ended() {
                    TokenError::refused(secret, user)
                } else if error.unauthenticated() {
                    TokenError::unauthenticated(secret, user)
                } else {
                    error.into()
                }
            })?;
        let mut of = of;
        // Slack's refresh tokens serve once: the new one takes the old one's place.
        let rotated = match renewed.refresh_token.filter(|next| *next != refresh) {
            None => {
                warn!(%secret, "Slack gave no new refresh token; the one used may stop working");
                None
            }
            Some(next) => match crate::secrets::vault() {
                Some(vault) => Some(vault.seal(secret, next.expose())),
                None => {
                    warn!(%secret, "no vault to keep the new refresh token in");
                    None
                }
            },
        };
        // Stored and kept under one lock, against the sign-in and its app as they are now: one
        // replaced or removed, or an app changed or gone, while Slack was asked gets nothing of
        // what was made. The refresh token is stored all the same, the one used being spent.
        {
            let mut policy = write(policy);
            if let Some((nonce, sealed)) = rotated {
                match policy.renew_owned_secret(secret, &of.nonce, nonce.clone(), sealed) {
                    Ok(true) => {
                        info!(%secret, account = user.who(), "refresh token renewed: Slack gave a new one, stored in place of the old");
                        of.nonce = nonce;
                    }
                    // Replaced meanwhile: said below.
                    Ok(false) => {}
                    Err(error) => {
                        warn!(%secret, %error, "the new refresh token could not be stored; the sign-in ends when this user token expires");
                    }
                }
            }
            let (now, _, _) = rotating_in(&policy, secret, user)?;
            if now != of {
                warn!(%secret, "the sign-in was replaced while its user token was made; the token is not used");
                return Err(TokenError::Changed(secret.clone()));
            }
            locked(&self.users).insert(
                secret.clone(),
                Kept {
                    of,
                    token: renewed.access_token.clone(),
                    expires_at: expires_at(renewed.expires_in, asked_at),
                },
            );
        }
        info!(%secret, account = user.who(), "Slack user token made");
        Ok(renewed.access_token)
    }

    /// Keeps the user token a rotating sign-in came with, so that the first request needs
    /// none made: `nonce` is the one the sign-in's refresh token was stored with.
    pub(crate) fn seed(
        &self,
        secret: &SecretRef,
        user: &SlackUser,
        nonce: Vec<u8>,
        token: Secret,
        expires_at: Timestamp,
    ) {
        let of = signed(user, nonce);
        locked(&self.users).insert(
            secret.clone(),
            Kept {
                of,
                token,
                expires_at,
            },
        );
    }

    fn kept(&self, secret: &SecretRef, of: &Signed, now: Timestamp) -> Option<Secret> {
        locked(&self.users)
            .get(secret)
            .filter(|kept| kept.of == *of && kept.expires_at.duration_since(now) > RENEW_MARGIN)
            .map(|kept| kept.token.clone())
    }

    /// Forgets the user token kept for the sign-in at `secret` whose value was stored with
    /// `nonce`, removed or replaced, and gives it back while it is good. One kept for another
    /// sign-in stored there since is left alone.
    pub fn forget(&self, secret: &SecretRef, nonce: &[u8]) -> Option<Secret> {
        let mut users = locked(&self.users);
        if users.get(secret).is_none_or(|kept| kept.of.nonce != nonce) {
            return None;
        }
        let kept = users.remove(secret)?;
        (kept.expires_at > Timestamp::now()).then_some(kept.token)
    }

    /// A sign-in of `owner`'s whose kept user token is `token`.
    pub(crate) fn keeping(
        &self,
        owner: &mondenkind_core::Principal,
        token: &Secret,
    ) -> Option<SecretRef> {
        locked(&self.users)
            .iter()
            .find(|(secret, kept)| secret.owner == *owner && kept.token == *token)
            .map(|(secret, _)| secret.clone())
    }

    /// Whether a user token of `secret`'s is kept.
    #[cfg(test)]
    pub(crate) fn keeps(&self, secret: &SecretRef) -> bool {
        locked(&self.users).contains_key(secret)
    }

    /// Trades the code a sign-in brought for the person's user token, with the client secret
    /// and the `redirect_uri` the sign-in was started with.
    pub(crate) async fn exchange_code(
        &self,
        app: &SlackOauthApp,
        client_secret: &Secret,
        code: &str,
        redirect_uri: &str,
    ) -> Result<Exchanged, SlackError> {
        #[derive(Deserialize)]
        struct AuthedUser {
            id: String,
            #[serde(default)]
            scope: Option<String>,
            #[serde(default)]
            access_token: Option<String>,
            #[serde(default)]
            refresh_token: Option<String>,
            #[serde(default)]
            expires_in: Option<u64>,
        }
        #[derive(Deserialize)]
        struct Place {
            id: String,
            #[serde(default)]
            name: Option<String>,
        }
        #[derive(Deserialize)]
        struct Answer {
            authed_user: AuthedUser,
            #[serde(default)]
            team: Option<Place>,
            #[serde(default)]
            enterprise: Option<Place>,
        }
        let body = self
            .call(
                "oauth.v2.access",
                &[
                    ("grant_type", "authorization_code"),
                    ("client_id", &app.client_id),
                    ("client_secret", client_secret.expose()),
                    ("code", code),
                    ("redirect_uri", redirect_uri),
                ],
                None,
            )
            .await?;
        let answer: Answer =
            serde_json::from_slice(&body).map_err(|_| SlackError::Answer(NOT_READ))?;
        let user = answer.authed_user;
        let access_token = user
            .access_token
            .filter(|token| !token.trim().is_empty())
            .ok_or(SlackError::Answer("it holds no user token"))?;
        // What is shown and logged of it is of the shape Slack's IDs and scopes have; a
        // workspace's name, of printable characters, or none.
        let ids = std::iter::once(&user.id)
            .chain(answer.team.as_ref().map(|team| &team.id))
            .chain(answer.enterprise.as_ref().map(|enterprise| &enterprise.id));
        if !ids.into_iter().all(|id| is_slack_id(id)) {
            return Err(SlackError::Answer(
                "it names someone or somewhere not as Slack's IDs are",
            ));
        }
        if !scopes_of(user.scope.as_deref())
            .iter()
            .all(|scope| is_scope(scope))
        {
            return Err(SlackError::Answer("it holds a scope not as Slack's are"));
        }
        Ok(Exchanged {
            user_id: user.id,
            team_id: answer.team.as_ref().map(|team| team.id.clone()),
            team_name: answer
                .team
                .and_then(|team| team.name)
                .filter(|name| name.chars().count() <= 100 && !name.chars().any(char::is_control)),
            enterprise_id: answer.enterprise.map(|enterprise| enterprise.id),
            access_token: Secret::new(access_token),
            scope: user.scope,
            // An empty one renews nothing: as good as none.
            refresh_token: user
                .refresh_token
                .filter(|token| !token.trim().is_empty())
                .map(Secret::new),
            expires_in: user.expires_in,
        })
    }

    /// Makes a user token from a refresh token, which Slack replaces with a new one.
    async fn renew(
        &self,
        client_id: &str,
        client_secret: &Secret,
        refresh: &Secret,
    ) -> Result<Renewed, SlackError> {
        /// The token, where an answer has one: at the top for a user's refresh token, or in
        /// `authed_user` as at sign-in. Slack's documents show the one and not the other for
        /// a renewal, so both are read.
        #[derive(Deserialize)]
        struct Token {
            #[serde(default)]
            access_token: Option<String>,
            #[serde(default)]
            token_type: Option<String>,
            #[serde(default)]
            refresh_token: Option<String>,
            #[serde(default)]
            expires_in: Option<u64>,
        }
        #[derive(Deserialize)]
        struct Answer {
            #[serde(flatten)]
            top: Token,
            #[serde(default)]
            authed_user: Option<Token>,
        }
        let body = self
            .call(
                "oauth.v2.access",
                &[
                    ("grant_type", "refresh_token"),
                    ("client_id", client_id),
                    ("client_secret", client_secret.expose()),
                    ("refresh_token", refresh.expose()),
                ],
                None,
            )
            .await?;
        let answer: Answer =
            serde_json::from_slice(&body).map_err(|_| SlackError::Answer(NOT_READ))?;
        let token = match answer.authed_user {
            Some(user) if user.access_token.is_some() => user,
            _ => answer.top,
        };
        if token
            .token_type
            .as_deref()
            .is_some_and(|kind| kind == "bot")
        {
            return Err(SlackError::Answer("it holds a bot token, not the person's"));
        }
        let access_token = token
            .access_token
            .filter(|token| !token.trim().is_empty())
            .ok_or(SlackError::Answer("it holds no user token"))?;
        Ok(Renewed {
            access_token: Secret::new(access_token),
            refresh_token: token
                .refresh_token
                .filter(|token| !token.trim().is_empty())
                .map(Secret::new),
            expires_in: token.expires_in,
        })
    }

    /// Revokes `token` on Slack; whether Slack says it was. One Slack says is revoked or
    /// expired already is as good as revoked; any other error is not, `invalid_auth` among
    /// them, which Slack answers a token from an address it does not take as well.
    pub(crate) async fn revoke(&self, token: &Secret) -> Result<bool, SlackError> {
        #[derive(Deserialize)]
        struct Answer {
            #[serde(default)]
            revoked: bool,
        }
        match self.call("auth.revoke", &[], Some(token)).await {
            Ok(body) => serde_json::from_slice::<Answer>(&body)
                .map(|answer| answer.revoked)
                .map_err(|_| SlackError::Answer(NOT_READ)),
            Err(error) if error.already_ended() => Ok(true),
            Err(error) => Err(error),
        }
    }

    /// Calls Slack's `method` with `form`, and with `bearer` as the token where it takes
    /// one; the answer, when it is `ok`.
    async fn call(
        &self,
        method: &str,
        form: &[(&str, &str)],
        bearer: Option<&Secret>,
    ) -> Result<Bytes, SlackError> {
        #[derive(Deserialize)]
        struct Outcome {
            ok: bool,
            #[serde(default)]
            error: Option<String>,
        }
        let mut request = form_post(&self.method_url(method), form);
        if let Some(token) = bearer {
            let mut value = http::HeaderValue::from_str(&format!("Bearer {}", token.expose()))
                .map_err(|_| SlackError::Answer("the token is no header value"))?;
            value.set_sensitive(true);
            request
                .headers_mut()
                .insert(http::header::AUTHORIZATION, value);
        }
        let (status, bytes) = self.send(request).await?;
        // Nothing of the answer is repeated, which may hold what was sent.
        if !status.is_success() {
            return Err(SlackError::Refused {
                status: status.as_u16(),
            });
        }
        let outcome: Outcome =
            serde_json::from_slice(&bytes).map_err(|_| SlackError::Answer(NOT_READ))?;
        if !outcome.ok {
            return Err(SlackError::named(outcome.error.as_deref()));
        }
        Ok(bytes)
    }

    /// Sends `request` to Slack and reads the whole answer, within [`REQUEST_TIMEOUT`].
    async fn send(
        &self,
        request: http::Request<Full<Bytes>>,
    ) -> Result<(http::StatusCode, Bytes), SlackError> {
        let exchange = async {
            let response = self
                .client
                .request(request)
                .await
                .map_err(|e| SlackError::Transport(error_chain(&e)))?;
            let status = response.status();
            let bytes = response
                .into_body()
                .collect()
                .await
                .map_err(|e| SlackError::Transport(error_chain(&e)))?
                .to_bytes();
            Ok::<_, SlackError>((status, bytes))
        };
        tokio::time::timeout(REQUEST_TIMEOUT, exchange)
            .await
            .map_err(|_| {
                SlackError::Transport(format!(
                    "no answer within {} seconds",
                    REQUEST_TIMEOUT.as_secs()
                ))
            })?
    }
}

/// What a renewal gives.
struct Renewed {
    access_token: Secret,
    refresh_token: Option<Secret>,
    expires_in: Option<u64>,
}

/// The sign-in at `secret` as stored now, while it is `user`: which it is, and where its
/// value is. Read without it.
fn current_in(
    policy: &PersistentPolicy,
    secret: &SecretRef,
    user: &SlackUser,
) -> Result<(Signed, SecretSource), TokenError> {
    let spec = policy
        .definitions()
        .secret(&secret.owner, &secret.name)
        .ok_or_else(|| TokenError::sign_in(secret, format!("{secret} is gone")))?;
    match (&spec.kind, &spec.source) {
        (SecretKind::SlackUser(now), SecretSource::Stored { nonce, .. }) if now == user => {
            Ok((signed(user, nonce.clone()), spec.source.clone()))
        }
        // Signed in again since the request was looked at.
        _ => Err(TokenError::Changed(secret.clone())),
    }
}

/// The sign-in at `secret` as stored now, with token rotation, while it is `user` and the app
/// it signed in through is still that app: which it is, where its refresh token is, and where
/// the app's client secret is. Read without either.
fn rotating_in(
    policy: &PersistentPolicy,
    secret: &SecretRef,
    user: &SlackUser,
) -> Result<(Signed, SecretSource, SecretSource), TokenError> {
    let (of, refresh) = current_in(policy, secret, user)?;
    let app = app_source_in(policy, secret, user)?;
    Ok((of, refresh, app))
}

/// Where the client secret of the app the sign-in at `secret` came through is, while that
/// secret is still the app.
fn app_source_in(
    policy: &PersistentPolicy,
    secret: &SecretRef,
    user: &SlackUser,
) -> Result<SecretSource, TokenError> {
    let app = policy
        .definitions()
        .secret(&user.app.owner, &user.app.name)
        .ok_or_else(|| {
            TokenError::sign_in(
                secret,
                format!("the app {} signed in through is gone", user.app),
            )
        })?;
    match &app.kind {
        SecretKind::SlackOauthApp(now) if user.signed_in_through(now) => Ok(app.source.clone()),
        _ => Err(TokenError::sign_in(
            secret,
            format!(
                "{} is not the app {} signed in through any more",
                user.app,
                user.who()
            ),
        )),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use axum::extract::State;
    use axum::http::HeaderMap;
    use axum::routing::post;
    use axum::{Json, Router};
    use mondenkind_core::{Principal, UserId};
    use mondenkind_store::slack::{SlackOauthAppConfig, SlackUserConfig};
    use mondenkind_store::{Definitions, OwnedSecret, SecretSpec};
    use serde_json::{Value, json};

    use super::*;

    pub(crate) const CLIENT_ID: &str = "33336676.569200954261";
    pub(crate) const CLIENT_SECRET: &str = "slack-client-secret";
    pub(crate) const REDIRECT: &str = "https://example.com/slack/callback";

    /// A client of Slack's for tests, reaching `base` plainly.
    pub(crate) fn test_slack(base: String) -> Slack {
        Slack::new(crate::github::tests::tcp_origins())
            .unwrap()
            .with_base(base)
    }

    /// How the fake Slack answers a code.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub(crate) enum Answer {
        /// A user token for alice in Acme, with the scopes asked for but `left_out`.
        #[default]
        Grant,
        /// The same, with token rotation: a refresh token, and a user token for 12 hours.
        Rotating,
        /// A user token in another workspace.
        OtherTeam,
        /// An organization-wide install: no workspace, the organization.
        Organization,
        /// No user token.
        NoUserToken,
        /// A user token, without saying its scopes.
        NoScope,
        /// A method's error.
        Refuse,
    }

    /// Something done in the middle of a call to the fake Slack.
    pub(crate) type Hook = Box<dyn FnOnce() + Send>;

    #[derive(Default)]
    pub(crate) struct Fake {
        pub(crate) answer: Mutex<Answer>,
        /// Scopes Slack leaves out of what it gives.
        pub(crate) left_out: Mutex<Vec<String>>,
        /// The form of every call to `oauth.v2.access`.
        pub(crate) calls: Mutex<Vec<HashMap<String, String>>>,
        /// The user scope each code was given for, by code.
        pub(crate) codes: Mutex<HashMap<String, String>>,
        /// Tokens made so far.
        pub(crate) made: Mutex<u32>,
        /// Refresh tokens are refused with this error, as when the sign-in was revoked.
        pub(crate) refuse_refresh: Mutex<Option<String>>,
        /// Renewals answer as at sign-in, in `authed_user`.
        pub(crate) nested_renewal: Mutex<bool>,
        /// The tokens revoked, and those `auth.revoke` refuses with an error.
        pub(crate) revoked: Mutex<Vec<String>>,
        pub(crate) refuse_revoke: Mutex<Option<String>>,
        /// Done while a renewal is under way, before Slack answers it.
        pub(crate) during_renewal: Mutex<Option<Hook>>,
        /// Done while a code is traded, before Slack answers.
        pub(crate) during_exchange: Mutex<Option<Hook>>,
        /// The user token a code is traded for, the same every time, as Slack gives a person
        /// signing in again; one made of the code when none.
        pub(crate) same_token: Mutex<Option<String>>,
    }

    impl Fake {
        fn made(&self) -> u32 {
            let mut made = self.made.lock().unwrap();
            *made += 1;
            *made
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

        /// Has the fake give a code for `user_scope`, as Slack does once the person consents.
        pub(crate) fn code_for(&self, user_scope: &str) -> String {
            let mut codes = self.codes.lock().unwrap();
            let code = format!("slack-code-{}", codes.len() + 1);
            codes.insert(code.clone(), user_scope.to_owned());
            code
        }
    }

    fn error(error: &str) -> Json<Value> {
        Json(json!({ "ok": false, "error": error }))
    }

    async fn access(State(fake): State<Arc<Fake>>, body: Bytes) -> Json<Value> {
        let form: HashMap<String, String> = form_urlencoded::parse(&body).into_owned().collect();
        fake.calls.lock().unwrap().push(form.clone());
        if form.get("client_id").map(String::as_str) != Some(CLIENT_ID) {
            return error("invalid_client_id");
        }
        if form.get("client_secret").map(String::as_str) != Some(CLIENT_SECRET) {
            return error("bad_client_secret");
        }
        match form["grant_type"].as_str() {
            "refresh_token" => {
                if let Some(refused) = fake.refuse_refresh.lock().unwrap().clone() {
                    return error(&refused);
                }
                let during = fake.during_renewal.lock().unwrap().take();
                if let Some(during) = during {
                    during();
                }
                let n = fake.made();
                let token = json!({
                    "access_token": format!("xoxe.xoxp-{n}-from-{}", form["refresh_token"]),
                    "token_type": "user",
                    "refresh_token": format!("xoxe-1-rotated-{n}"),
                    "expires_in": 43200,
                });
                if *fake.nested_renewal.lock().unwrap() {
                    return Json(json!({ "ok": true, "authed_user": token }));
                }
                let mut body = token;
                body["ok"] = json!(true);
                body["team"] = json!({ "id": "T0123ABCDE", "name": "Acme" });
                Json(body)
            }
            "authorization_code" => {
                let asked = fake.codes.lock().unwrap().get(&form["code"]).cloned();
                let Some(asked) = asked else {
                    return error("invalid_code");
                };
                if form.get("redirect_uri").map(String::as_str) != Some(REDIRECT) {
                    return error("bad_redirect_uri");
                }
                let during = fake.during_exchange.lock().unwrap().take();
                if let Some(during) = during {
                    during();
                }
                let answer = *fake.answer.lock().unwrap();
                if answer == Answer::Refuse {
                    return error("invalid_code");
                }
                let left_out = fake.left_out.lock().unwrap().clone();
                let scope = asked
                    .split(',')
                    .filter(|scope| !left_out.iter().any(|out| out == scope))
                    .collect::<Vec<_>>()
                    .join(",");
                let code = &form["code"];
                let mut user = json!({
                    "id": "U0123ABCDE",
                    "scope": scope,
                    "access_token": format!("xoxp-{code}"),
                    "token_type": "user",
                });
                if answer == Answer::Rotating {
                    user["access_token"] = json!(format!("xoxe.xoxp-{code}"));
                    user["refresh_token"] = json!(format!("xoxe-1-{code}"));
                    user["expires_in"] = json!(43200);
                }
                if let Some(same) = fake.same_token.lock().unwrap().clone() {
                    user["access_token"] = json!(same);
                }
                if answer == Answer::NoScope {
                    user.as_object_mut().unwrap().remove("scope");
                }
                if answer == Answer::NoUserToken {
                    user.as_object_mut().unwrap().remove("access_token");
                }
                let (team, enterprise) = match answer {
                    Answer::OtherTeam => {
                        (json!({ "id": "T9999OTHER", "name": "Other" }), json!(null))
                    }
                    Answer::Organization => (
                        json!(null),
                        json!({ "id": "E0123ABCDE", "name": "Acme Org" }),
                    ),
                    _ => (json!({ "id": "T0123ABCDE", "name": "Acme" }), json!(null)),
                };
                Json(json!({
                    "ok": true,
                    "app_id": "A0KRD7HC3",
                    "authed_user": user,
                    "team": team,
                    "enterprise": enterprise,
                    "is_enterprise_install": answer == Answer::Organization,
                }))
            }
            other => panic!("grant_type {other}"),
        }
    }

    async fn revoke(State(fake): State<Arc<Fake>>, headers: HeaderMap) -> Json<Value> {
        if let Some(refused) = fake.refuse_revoke.lock().unwrap().clone() {
            return error(&refused);
        }
        let token = headers
            .get(http::header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "))
            .unwrap_or("")
            .to_owned();
        let mut revoked = fake.revoked.lock().unwrap();
        if token.is_empty() {
            return error("not_authed");
        }
        if revoked.contains(&token) {
            return error("token_revoked");
        }
        revoked.push(token);
        Json(json!({ "ok": true, "revoked": true }))
    }

    pub(crate) async fn fake_slack() -> (Arc<Fake>, String) {
        let fake = Arc::new(Fake::default());
        let router = Router::new()
            .route("/api/oauth.v2.access", post(access))
            .route("/api/auth.revoke", post(revoke))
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
        "group:staff/slack-login".parse().unwrap()
    }

    pub(crate) fn secret() -> SecretRef {
        "user:alice/slack".parse().unwrap()
    }

    pub(crate) fn app() -> SlackOauthApp {
        SlackOauthApp::from_config(SlackOauthAppConfig {
            client_id: CLIENT_ID.into(),
            scopes: vec![
                "search:read".into(),
                "users:read".into(),
                "chat:write".into(),
            ],
            redirect_uri: Some(REDIRECT.into()),
            team: None,
        })
        .unwrap()
    }

    pub(crate) fn user(rotating: bool) -> SlackUser {
        SlackUser::from_config(SlackUserConfig {
            app: app_ref().to_string(),
            client_id: CLIENT_ID.into(),
            user_id: "U0123ABCDE".into(),
            team_id: Some("T0123ABCDE".into()),
            team_name: Some("Acme".into()),
            enterprise_id: None,
            scopes: vec!["search:read".into()],
            rotating,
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

    /// Definitions where alice is a member of `staff`, which keeps the app
    /// `group:staff/slack-login`; with `signed_in`, she has signed in through it as
    /// `user:alice/slack`, rotating or not.
    pub(crate) fn with_app(mut definitions: Definitions, signed_in: Option<bool>) -> SharedPolicy {
        let staff = mondenkind_core::GroupId::new("staff").unwrap();
        definitions
            .attachments
            .entry(Principal::User(alice()))
            .or_default();
        definitions
            .attachments
            .entry(Principal::Group(staff.clone()))
            .or_default();
        definitions
            .members
            .entry(staff)
            .or_default()
            .insert(alice());
        let policy =
            crate::state::shared_in_memory_with(definitions.policy().unwrap(), definitions);
        store(
            &policy,
            &app_ref(),
            SecretKind::SlackOauthApp(app()),
            CLIENT_SECRET,
        );
        if let Some(rotating) = signed_in {
            let value = if rotating { "xoxe-1-0" } else { "xoxp-0" };
            store(
                &policy,
                &secret(),
                SecretKind::SlackUser(user(rotating)),
                value,
            );
        }
        policy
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

    async fn slack_with_alice(rotating: bool) -> (Arc<Slack>, Arc<Fake>, SharedPolicy) {
        crate::secrets::test_vault();
        let (fake, base) = fake_slack().await;
        (
            Arc::new(test_slack(base)),
            fake,
            with_app(Definitions::default(), Some(rotating)),
        )
    }

    #[tokio::test]
    async fn a_user_token_that_does_not_rotate_is_the_stored_one() {
        let (slack, fake, policy) = slack_with_alice(false).await;
        let token = slack
            .user_token(&policy, &secret(), &user(false))
            .await
            .unwrap();
        assert_eq!(token.expose(), "xoxp-0");
        assert!(fake.calls.lock().unwrap().is_empty());
        // It needs nothing of the app's: gone, the sign-in still serves.
        write(&policy)
            .delete_owned_secret(
                &app_ref().owner,
                &app_ref().name,
                &alice(),
                Timestamp::now(),
            )
            .unwrap();
        let token = slack
            .user_token(&policy, &secret(), &user(false))
            .await
            .unwrap();
        assert_eq!(token.expose(), "xoxp-0");
        // Another sign-in under the name now: the request is told so.
        let error = slack
            .user_token(&policy, &secret(), &user(true))
            .await
            .unwrap_err();
        assert!(matches!(error, TokenError::Changed(_)), "{error}");
    }

    #[tokio::test]
    async fn a_rotating_sign_in_makes_one_user_token_at_a_time_and_stores_the_new_refresh_token() {
        let (slack, fake, policy) = slack_with_alice(true).await;
        let (secret, user) = (secret(), user(true));
        let (first, second) = tokio::join!(
            slack.user_token(&policy, &secret, &user),
            slack.user_token(&policy, &secret, &user)
        );
        let first = first.unwrap();
        assert_eq!(first.expose(), "xoxe.xoxp-1-from-xoxe-1-0");
        assert_eq!(second.unwrap(), first);
        let calls = fake.calls_of("refresh_token");
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0]["refresh_token"], "xoxe-1-0");
        assert_eq!(calls[0]["client_secret"], CLIENT_SECRET);
        assert_eq!(stored_value(&policy, &secret), "xoxe-1-rotated-1");
        // Kept: no call for the next request.
        assert_eq!(
            slack.user_token(&policy, &secret, &user).await.unwrap(),
            first
        );
        assert_eq!(fake.calls_of("refresh_token").len(), 1);
        // Kept for the sign-in stored with another nonce, it stays.
        assert_eq!(slack.forget(&secret, b"another"), None);
        assert_eq!(slack.keeping(&secret.owner, &first), Some(secret.clone()));
        // Gone with the secret; the next one comes from the new refresh token.
        let nonce = match &crate::secrets::spec(&read(&policy), &secret)
            .unwrap()
            .source
        {
            SecretSource::Stored { nonce, .. } => nonce.clone(),
            other => panic!("{other:?}"),
        };
        assert_eq!(slack.forget(&secret, &nonce), Some(first));
        *fake.nested_renewal.lock().unwrap() = true;
        let next = slack.user_token(&policy, &secret, &user).await.unwrap();
        assert_eq!(next.expose(), "xoxe.xoxp-2-from-xoxe-1-rotated-1");
        assert_eq!(stored_value(&policy, &secret), "xoxe-1-rotated-2");
    }

    #[tokio::test]
    async fn a_refresh_token_slack_refuses_says_to_sign_in_again_through_the_app() {
        let (slack, fake, policy) = slack_with_alice(true).await;
        *fake.refuse_refresh.lock().unwrap() = Some("invalid_refresh_token".into());
        let error = slack
            .user_token(&policy, &secret(), &user(true))
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(
            error,
            "Slack no longer accepts the sign-in, which was revoked or has expired; sign in again: mondenkind user slack login --app group:staff/slack-login"
        );
        // The app replaced by another: its client secret goes to nobody else's sign-in.
        *fake.refuse_refresh.lock().unwrap() = None;
        store(
            &policy,
            &app_ref(),
            SecretKind::SlackOauthApp(SlackOauthApp {
                client_id: "1.2".into(),
                ..app()
            }),
            CLIENT_SECRET,
        );
        let error = slack
            .user_token(&policy, &secret(), &user(true))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("is not the app U0123ABCDE on Acme signed in through any more"),
            "{error}"
        );
        assert!(error.contains("--app <owner/name>"), "{error}");
        assert!(fake.calls_of("refresh_token").len() == 1);
    }

    #[tokio::test]
    async fn a_refresh_token_slack_answers_invalid_auth_is_not_said_to_be_revoked_or_expired() {
        let (slack, fake, policy) = slack_with_alice(true).await;
        *fake.refuse_refresh.lock().unwrap() = Some("invalid_auth".into());
        let error = slack
            .user_token(&policy, &secret(), &user(true))
            .await
            .unwrap_err()
            .to_string();
        // Slack says so of a request from an address it does not take too.
        assert!(error.starts_with("Slack said invalid_auth"), "{error}");
        assert!(!error.contains("revoked or has expired"), "{error}");
        assert!(
            error.ends_with("mondenkind user slack login --app group:staff/slack-login"),
            "{error}"
        );
        assert!(!slack.keeps(&secret()));
    }

    #[tokio::test]
    async fn a_rotating_sign_in_whose_app_is_gone_or_another_gets_no_user_token_not_even_the_one_kept()
     {
        let (slack, fake, policy) = slack_with_alice(true).await;
        let (secret, user) = (secret(), user(true));
        slack.user_token(&policy, &secret, &user).await.unwrap();
        assert!(slack.keeps(&secret));
        // The app removed: the token kept is not given.
        write(&policy)
            .delete_owned_secret(
                &app_ref().owner,
                &app_ref().name,
                &alice(),
                Timestamp::now(),
            )
            .unwrap();
        let error = slack
            .user_token(&policy, &secret, &user)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("the app group:staff/slack-login signed in through is gone"),
            "{error}"
        );
        // Replaced by another app's: neither.
        store(
            &policy,
            &app_ref(),
            SecretKind::SlackOauthApp(SlackOauthApp {
                client_id: "1.2".into(),
                ..app()
            }),
            CLIENT_SECRET,
        );
        let error = slack
            .user_token(&policy, &secret, &user)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("is not the app U0123ABCDE on Acme signed in through any more"),
            "{error}"
        );
        assert_eq!(fake.calls_of("refresh_token").len(), 1);

        // One made while the app goes is not given, nor kept. The refresh token Slack gave
        // with it is stored all the same, the one used being spent.
        let (slack, fake, policy) = slack_with_alice(true).await;
        let removing = policy.clone();
        *fake.during_renewal.lock().unwrap() = Some(Box::new(move || {
            write(&removing)
                .delete_owned_secret(
                    &app_ref().owner,
                    &app_ref().name,
                    &alice(),
                    Timestamp::now(),
                )
                .unwrap();
        }));
        let error = slack.user_token(&policy, &secret, &user).await.unwrap_err();
        assert!(matches!(error, TokenError::SignIn { .. }), "{error}");
        assert!(!slack.keeps(&secret));
        assert_eq!(stored_value(&policy, &secret), "xoxe-1-rotated-1");
    }

    #[tokio::test]
    async fn a_sign_in_replaced_while_its_token_is_made_gets_none_of_it() {
        let (slack, fake, policy) = slack_with_alice(true).await;
        let replacing = policy.clone();
        *fake.during_renewal.lock().unwrap() = Some(Box::new(move || {
            store(
                &replacing,
                &secret(),
                SecretKind::SlackUser(user(true)),
                "xoxe-1-signed-in-again",
            );
        }));
        let error = slack
            .user_token(&policy, &secret(), &user(true))
            .await
            .unwrap_err();
        assert!(matches!(error, TokenError::Changed(_)), "{error}");
        assert!(!slack.keeps(&secret()));
        // What was stored meanwhile is not overwritten with the rotated token.
        assert_eq!(stored_value(&policy, &secret()), "xoxe-1-signed-in-again");
    }

    #[tokio::test]
    async fn revoking_a_token_slack_no_longer_takes_is_as_good_as_done() {
        let (slack, fake, _policy) = slack_with_alice(false).await;
        let token = Secret::new("xoxp-0".to_owned());
        assert!(slack.revoke(&token).await.unwrap());
        assert_eq!(*fake.revoked.lock().unwrap(), ["xoxp-0"]);
        assert!(slack.revoke(&token).await.unwrap());
        *fake.refuse_revoke.lock().unwrap() = Some("ratelimited".into());
        assert_eq!(
            slack.revoke(&token).await.unwrap_err().to_string(),
            "Slack said ratelimited"
        );
    }

    #[test]
    fn what_is_shown_of_a_sign_in_is_as_slacks_ids_and_scopes_are() {
        assert!(is_slack_id("U0123ABCDE") && is_slack_id("E0123ABCDE"));
        for id in ["", "u0123", "U0123 ABC", "U\u{1b}[31m", &"U".repeat(33)] {
            assert!(!is_slack_id(id), "{id:?}");
        }
        assert!(is_scope("search:read") && is_scope("admin.users:read"));
        for scope in ["", "Search:read", "a b", "a\nb", &"a".repeat(65)] {
            assert!(!is_scope(scope), "{scope:?}");
        }
    }

    #[test]
    fn scopes_are_read_from_slacks_comma_separated_list() {
        assert_eq!(
            scopes_of(Some("search:read, users:read,,")),
            ["search:read", "users:read"]
        );
        assert_eq!(
            missing(
                &["search:read".into(), "chat:write".into()],
                Some("search:read")
            ),
            ["chat:write"]
        );
        assert_eq!(missing(&["search:read".into()], None), ["search:read"]);
    }
}
