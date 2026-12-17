//! User tokens: GitHub tokens acting as a person who signed in (`github-user`). Their user
//! token is renewed from the refresh token stored at sign-in, which GitHub rotates at every
//! renewal. It serves every account the App is installed in, and is put into requests as it
//! is when the grant's scope is empty; a scope has it narrowed by the scoped token API to
//! one account's repositories and to permissions. Only narrowed tokens are handed out; the
//! user token goes only to GitHub, and the refresh token never leaves ProxyBox.
//!
//! Everything is sent to the GitHub and the client the person signed in through, as their
//! secret pins them, and only while the App's secret is still that App.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use base64::Engine;
use bytes::Bytes;
use http_body_util::Full;
use jiff::{SignedDuration, Timestamp};
use mondenkind_api as api;
use mondenkind_core::{Scope, SecretRef};
use mondenkind_store::github::{GithubOauthApp, GithubUser};
use mondenkind_store::{SecretKind, SecretSource};
use serde::Deserialize;
use tracing::{debug, info, warn};

use crate::github::{GithubError, IssuedToken, MintError, Minter, refusal_detail};
use crate::secrets::Secret;
use crate::state::{SharedPolicy, read, write};

/// A cached token is replaced when less than this remains.
const RENEW_MARGIN: SignedDuration = SignedDuration::from_mins(5);
/// How long a user token lasts when GitHub does not say: its documented eight hours.
const USER_TOKEN_LIFETIME: SignedDuration = SignedDuration::from_hours(8);

/// What the minter keeps of sign-ins.
#[derive(Default)]
pub(crate) struct Users {
    /// Each sign-in's user token.
    access: Mutex<HashMap<SecretRef, Access>>,
    /// The narrowed tokens made from them, with the generation of the user token each was
    /// made from: a renewal ends the user token before it, and what was made from it.
    scoped: Mutex<HashMap<Wanted, (u64, IssuedToken)>>,
    /// The generation the next user token gets.
    generations: AtomicU64,
    /// One renewal at a time for each sign-in: a second one, with the refresh token the
    /// first has just used up, would fail and end the sign-in for nothing.
    renewing: Mutex<HashMap<SecretRef, Arc<tokio::sync::Mutex<()>>>>,
}

/// A sign-in's user token, for the sign-in it is of.
#[derive(Clone)]
struct Access {
    of: Signed,
    /// Which user token of the sign-in this is; every one gets a new number.
    generation: u64,
    token: Secret,
    expires_at: Timestamp,
}

/// Which sign-in: who, through which App, on which GitHub. A token of an earlier sign-in
/// of someone else under the same name is never theirs.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Signed {
    host: String,
    client_id: String,
    user_id: u64,
}

impl Signed {
    fn of(user: &GithubUser) -> Self {
        Self {
            host: user.host.clone(),
            client_id: user.client_id.clone(),
            user_id: user.user_id,
        }
    }
}

/// What a narrowed token is asked for.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Wanted {
    secret: SecretRef,
    of: Signed,
    account: String,
    /// Repository names in the account; empty asks for every repository there.
    repositories: Vec<String>,
    /// Empty asks for what the App and the person may do.
    permissions: BTreeMap<String, String>,
}

impl Minter {
    /// A token acting as the person `secret`'s sign-in `user` is of: for the empty `scope`,
    /// the sign-in's user token itself, good in every account the App is installed in; else
    /// one narrowed to the scope's account, repositories and permissions.
    pub async fn user_token(
        &self,
        policy: &SharedPolicy,
        secret: &SecretRef,
        user: &GithubUser,
        scope: &Scope,
    ) -> Result<IssuedToken, MintError> {
        let narrowed = user.narrow(scope)?;
        // Nothing of a sign-in serves once the App's secret is not that App any more.
        pinned_app_source(policy, user)?;
        let Some(account) = narrowed.account.as_deref() else {
            let access = self.user_access(policy, secret, user).await?;
            return Ok(IssuedToken {
                token: access.token,
                expires_at: access.expires_at,
                permissions: BTreeMap::new(),
            });
        };
        let wanted = Wanted {
            secret: secret.clone(),
            of: Signed::of(user),
            account: account.to_owned(),
            // `owner/*` among them asks for the whole account.
            repositories: if narrowed.repositories.iter().any(|r| r.name.is_none()) {
                Vec::new()
            } else {
                narrowed
                    .repositories
                    .iter()
                    .filter_map(|r| r.name.clone())
                    .collect()
            },
            permissions: narrowed.permissions,
        };
        let now = Timestamp::now();
        if let Some(cached) = self.cached_scoped(&wanted, now) {
            debug!(%secret, account, "user token from the cache");
            return Ok(cached);
        }
        let client_secret = client_secret(policy, user)?;
        let access = self.user_access(policy, secret, user).await?;
        let (access, issued) = match self.narrow(&client_secret, user, &access, &wanted).await {
            // GitHub says 404 for a user token it no longer takes, and for an account it does
            // not know. Only the first is mended by renewing, which uses the refresh token up
            // and ends every token made so far: GitHub is asked which it is.
            Err(refused @ GithubError::Refused { status: 404, .. }) => {
                if self.takes(&client_secret, user, &access).await? {
                    return Err(refused.into());
                }
                self.forget_access(secret, access.generation);
                let access = self.user_access(policy, secret, user).await?;
                let issued = self.narrow(&client_secret, user, &access, &wanted).await?;
                (access, issued)
            }
            other => (access, other?),
        };
        info!(
            %secret,
            github = %user.host,
            login = %user.login,
            account,
            repositories = wanted.repositories.join(","),
            permissions = ?wanted.permissions,
            expires_at = %issued.expires_at,
            "user token minted"
        );
        self.users_cache()
            .scoped
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(wanted, (access.generation, issued.clone()));
        Ok(issued)
    }

    /// Keeps the user token a sign-in came with, so that the first use needs no renewal.
    pub(crate) fn seed_user_access(
        &self,
        secret: &SecretRef,
        user: &GithubUser,
        token: Secret,
        expires_at: Timestamp,
    ) {
        self.keep_access(secret, Signed::of(user), token, expires_at);
    }

    /// Keeps a new user token of `secret`'s sign-in, which ends the one before and what was
    /// made from it.
    fn keep_access(
        &self,
        secret: &SecretRef,
        of: Signed,
        token: Secret,
        expires_at: Timestamp,
    ) -> Access {
        let users = self.users_cache();
        let access = Access {
            of,
            generation: users.generations.fetch_add(1, Ordering::Relaxed),
            token,
            expires_at,
        };
        users
            .access
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(secret.clone(), access.clone());
        users
            .scoped
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|wanted, _| wanted.secret != *secret);
        access
    }

    /// A narrowed token made from the sign-in's current user token.
    fn cached_scoped(&self, wanted: &Wanted, now: Timestamp) -> Option<IssuedToken> {
        let current = self.cached_access(&wanted.secret, &wanted.of, now)?;
        self.users_cache()
            .scoped
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(wanted)
            .filter(|(generation, token)| {
                *generation == current.generation
                    && token.expires_at.duration_since(now) > RENEW_MARGIN
            })
            .map(|(_, token)| token.clone())
    }

    fn cached_access(&self, secret: &SecretRef, of: &Signed, now: Timestamp) -> Option<Access> {
        self.users_cache()
            .access
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(secret)
            .filter(|access| {
                access.of == *of && access.expires_at.duration_since(now) > RENEW_MARGIN
            })
            .cloned()
    }

    /// Holds `secret`'s sign-in: nothing renews it until the guard goes. Whoever replaces or
    /// forgets a sign-in holds it, so that no renewal stores a refresh token over the change,
    /// nor uses up the one being ended.
    pub(crate) async fn hold_sign_in(
        &self,
        secret: &SecretRef,
    ) -> tokio::sync::OwnedMutexGuard<()> {
        let lock = self
            .users_cache()
            .renewing
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(secret.clone())
            .or_default()
            .clone();
        lock.lock_owned().await
    }

    /// Takes what is kept of `secret`'s sign-in out of the cache, for ending it: its user
    /// token and the narrowed ones made from it.
    pub(crate) fn take_tokens(&self, secret: &SecretRef) -> Vec<Secret> {
        let users = self.users_cache();
        let mut tokens: Vec<Secret> = users
            .access
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(secret)
            .map(|access| access.token)
            .into_iter()
            .collect();
        users
            .scoped
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|wanted, (_, issued)| {
                let theirs = wanted.secret == *secret;
                if theirs {
                    tokens.push(issued.token.clone());
                }
                !theirs
            });
        tokens
    }

    /// Ends on GitHub the sign-in `user`, stored no more: `refresh`, its refresh token as it
    /// was stored, is used up, which ends it and every user token made from it so far (GitHub
    /// rotates refresh tokens); the user token that gives, and `tokens`, are revoked. GitHub
    /// has no way to revoke a refresh token itself: the one the renewal gives is dropped
    /// unseen. So nothing ProxyBox ever stored works any more, backups included.
    pub(crate) async fn end_sign_in(
        &self,
        policy: &SharedPolicy,
        user: &GithubUser,
        refresh: Result<Secret, String>,
        mut tokens: Vec<Secret>,
    ) -> api::SignInEnd {
        let app = user.pinned_app();
        let alive = match refresh {
            Err(error) => Some(error),
            Ok(refresh) => match self.renew(&app, &refresh).await {
                Ok(renewed) => {
                    tokens.push(Secret::new(renewed.access_token));
                    None
                }
                // Ended on GitHub already.
                Err(MintError::SignIn(_)) => None,
                Err(error) => Some(error.to_string()),
            },
        };
        let mut lapsing = None;
        if !tokens.is_empty() {
            match client_secret(policy, user) {
                Ok(client_secret) => {
                    for token in &tokens {
                        if let Err(error) =
                            self.revoke_user_token(&app, &client_secret, token).await
                        {
                            lapsing = Some(error.to_string());
                        }
                    }
                }
                Err(error) => lapsing = Some(error.to_string()),
            }
        }
        let end = match (alive, lapsing) {
            (Some(reason), _) => api::SignInEnd {
                state: api::SignInEndState::Alive,
                service: api::SignInService::Github,
                reason: Some(format!(
                    "{reason}; end it on GitHub: {}/settings/apps/authorizations",
                    app.web_base()
                )),
            },
            (None, Some(reason)) => api::SignInEnd {
                state: api::SignInEndState::Lapsing,
                service: api::SignInService::Github,
                reason: Some(reason),
            },
            (None, None) => api::SignInEnd {
                state: api::SignInEndState::Ended,
                service: api::SignInService::Github,
                reason: None,
            },
        };
        match end.state {
            api::SignInEndState::Ended => {
                info!(github = %user.host, login = %user.login, "sign-in ended on GitHub");
            }
            state => {
                warn!(github = %user.host, login = %user.login, ?state, reason = end.reason.as_deref().unwrap_or_default(), "sign-in not wholly ended on GitHub");
            }
        }
        end
    }

    /// Revokes the user token `token` of `app`, with the App's client ID and secret; one
    /// GitHub no longer takes is gone already.
    pub(crate) async fn revoke_user_token(
        &self,
        app: &GithubOauthApp,
        client_secret: &Secret,
        token: &Secret,
    ) -> Result<(), GithubError> {
        let body = serde_json::json!({ "access_token": token.expose() }).to_string();
        let request = http::Request::delete(format!(
            "{}/applications/{}/token",
            self.api_base_of(app),
            app.client_id
        ))
        .header(
            http::header::AUTHORIZATION,
            basic(&app.client_id, client_secret),
        )
        .header(http::header::ACCEPT, "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .header(http::header::USER_AGENT, "mondenkind")
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))
        .expect("static request parts");
        let (status, bytes) = self.send(request).await?;
        match status.as_u16() {
            200..=299 | 404 => Ok(()),
            status => Err(GithubError::Refused {
                status,
                detail: refusal_detail(&bytes),
            }),
        }
    }

    /// Forgets `secret`'s user token if it is still the one of `generation`: one renewed
    /// meanwhile, by a request that failed alongside, is the good one.
    fn forget_access(&self, secret: &SecretRef, generation: u64) {
        let mut access = self
            .users_cache()
            .access
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if access
            .get(secret)
            .is_some_and(|current| current.generation == generation)
        {
            access.remove(secret);
        }
    }

    /// The sign-in's user token: from the cache, else renewed from the refresh token, whose
    /// successor is stored in its place.
    async fn user_access(
        &self,
        policy: &SharedPolicy,
        secret: &SecretRef,
        user: &GithubUser,
    ) -> Result<Access, MintError> {
        let of = Signed::of(user);
        if let Some(access) = self.cached_access(secret, &of, Timestamp::now()) {
            return Ok(access);
        }
        let _renewing = self.hold_sign_in(secret).await;
        // Renewed while this waited.
        if let Some(access) = self.cached_access(secret, &of, Timestamp::now()) {
            return Ok(access);
        }
        // The refresh token as stored now, of this very sign-in.
        let (old_nonce, refresh) = {
            let policy = read(policy);
            let spec = policy
                .definitions()
                .secret(&secret.owner, &secret.name)
                .ok_or_else(|| MintError::SignIn(format!("{secret} is gone")))?;
            match (&spec.kind, &spec.source) {
                (SecretKind::GithubUser(now), SecretSource::Stored { nonce, .. })
                    if now == user =>
                {
                    let refresh = crate::secrets::read_source(secret, &spec.source)
                        .map_err(|e| MintError::SignIn(e.to_string()))?;
                    (nonce.clone(), refresh)
                }
                _ => {
                    return Err(MintError::SignIn(format!(
                        "{secret} is another sign-in now; use it again"
                    )));
                }
            }
        };
        let app = user.pinned_app();
        let answer = self.renew(&app, &refresh).await?;
        let expires_at = Timestamp::now()
            + answer
                .expires_in
                .and_then(|s| i64::try_from(s).ok())
                .map_or(USER_TOKEN_LIFETIME, SignedDuration::from_secs);
        // GitHub has used the old refresh token up: its successor must take its place.
        if let Some(next) = answer.refresh_token {
            match crate::secrets::vault() {
                Some(vault) => {
                    let (nonce, sealed) = vault.seal(secret, &next);
                    match write(policy).renew_owned_secret(secret, &old_nonce, nonce, sealed) {
                        Ok(true) => debug!(%secret, "refresh token renewed"),
                        Ok(false) => {
                            warn!(%secret, "the sign-in was replaced while it was renewed; the renewed refresh token is not kept");
                        }
                        Err(error) => {
                            warn!(%secret, %error, "the renewed refresh token could not be stored; the sign-in ends when this user token does");
                        }
                    }
                }
                None => warn!(%secret, "no vault to keep the renewed refresh token in"),
            }
        }
        info!(%secret, github = %user.host, login = %user.login, %expires_at, "user token renewed");
        Ok(self.keep_access(secret, of, Secret::new(answer.access_token), expires_at))
    }

    /// Trades `refresh` for a new user token and refresh token. A device-flow sign-in needs
    /// no client secret for it.
    async fn renew(&self, app: &GithubOauthApp, refresh: &Secret) -> Result<Renewed, MintError> {
        #[derive(Deserialize)]
        struct Answer {
            #[serde(default)]
            access_token: Option<String>,
            #[serde(default)]
            expires_in: Option<u64>,
            #[serde(default)]
            refresh_token: Option<String>,
            #[serde(default)]
            error: Option<String>,
            #[serde(default)]
            error_description: Option<String>,
        }
        let url = format!("{}/login/oauth/access_token", self.web_base_of(app));
        let (status, bytes) = self
            .send(crate::github_login::form_post(
                &url,
                &[
                    ("client_id", &app.client_id),
                    ("grant_type", "refresh_token"),
                    ("refresh_token", refresh.expose()),
                ],
            ))
            .await?;
        if !status.is_success() {
            return Err(GithubError::Refused {
                status: status.as_u16(),
                detail: refusal_detail(&bytes),
            }
            .into());
        }
        let answer: Answer =
            serde_json::from_slice(&bytes).map_err(|e| GithubError::Answer(e.to_string()))?;
        match (answer.error, answer.access_token) {
            (Some(error), _) if error == "bad_refresh_token" => Err(MintError::SignIn(
                "the sign-in expired or was revoked on GitHub".to_owned(),
            )),
            (Some(error), _) => Err(GithubError::Refused {
                status: status.as_u16(),
                detail: match answer.error_description {
                    Some(description) => format!("{error}: {description}"),
                    None => error,
                },
            }
            .into()),
            (None, Some(access_token)) => Ok(Renewed {
                access_token,
                expires_in: answer.expires_in,
                refresh_token: answer.refresh_token,
            }),
            (None, None) => Err(GithubError::Answer("no token in the answer".to_owned()).into()),
        }
    }

    /// Whether GitHub still takes the user token `access` (its "check a token"), with the
    /// App's client ID and secret.
    async fn takes(
        &self,
        client_secret: &Secret,
        user: &GithubUser,
        access: &Access,
    ) -> Result<bool, GithubError> {
        let app = user.pinned_app();
        let body = serde_json::json!({ "access_token": access.token.expose() }).to_string();
        let request = http::Request::post(format!(
            "{}/applications/{}/token",
            self.api_base_of(&app),
            app.client_id
        ))
        .header(
            http::header::AUTHORIZATION,
            basic(&app.client_id, client_secret),
        )
        .header(http::header::ACCEPT, "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .header(http::header::USER_AGENT, "mondenkind")
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))
        .expect("static request parts");
        let (status, bytes) = self.send(request).await?;
        match status.as_u16() {
            200..=299 => Ok(true),
            404 => Ok(false),
            status => Err(GithubError::Refused {
                status,
                detail: refusal_detail(&bytes),
            }),
        }
    }

    /// Narrows `access` as `wanted` says, with the App's client ID and secret.
    async fn narrow(
        &self,
        client_secret: &Secret,
        user: &GithubUser,
        access: &Access,
        wanted: &Wanted,
    ) -> Result<IssuedToken, GithubError> {
        #[derive(serde::Serialize)]
        struct Body<'a> {
            access_token: &'a str,
            target: &'a str,
            #[serde(skip_serializing_if = "Vec::is_empty")]
            repositories: &'a Vec<String>,
            #[serde(skip_serializing_if = "BTreeMap::is_empty")]
            permissions: &'a BTreeMap<String, String>,
        }
        #[derive(Deserialize)]
        struct Answer {
            token: String,
            #[serde(default)]
            expires_at: Option<Timestamp>,
        }
        let app = user.pinned_app();
        let body = serde_json::to_vec(&Body {
            access_token: access.token.expose(),
            target: &wanted.account,
            repositories: &wanted.repositories,
            permissions: &wanted.permissions,
        })
        .expect("plain data");
        let request = http::Request::post(format!(
            "{}/applications/{}/token/scoped",
            self.api_base_of(&app),
            app.client_id
        ))
        .header(
            http::header::AUTHORIZATION,
            basic(&app.client_id, client_secret),
        )
        .header(http::header::ACCEPT, "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .header(http::header::USER_AGENT, "mondenkind")
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))
        .expect("static request parts");
        let (status, bytes) = self.send(request).await?;
        if !status.is_success() {
            let detail = refusal_detail(&bytes);
            warn!(github = %user.host, login = %user.login, account = %wanted.account, status = status.as_u16(), %detail, "GitHub refused to narrow a user token");
            return Err(GithubError::Refused {
                status: status.as_u16(),
                detail,
            });
        }
        let answer: Answer =
            serde_json::from_slice(&bytes).map_err(|e| GithubError::Answer(e.to_string()))?;
        Ok(IssuedToken {
            token: Secret::new(answer.token),
            // Never past the user token it is made from.
            expires_at: answer
                .expires_at
                .map_or(access.expires_at, |at| at.min(access.expires_at)),
            permissions: wanted.permissions.clone(),
        })
    }
}

/// What a renewal gives.
struct Renewed {
    access_token: String,
    expires_in: Option<u64>,
    refresh_token: Option<String>,
}

/// An `Authorization` value for the App's own calls: its client ID and secret.
fn basic(client_id: &str, client_secret: &Secret) -> String {
    let pair = format!("{client_id}:{}", client_secret.expose());
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(pair)
    )
}

/// The sign-in stored at `secret`, with its refresh token, or why that cannot be read.
pub(crate) fn sign_in_at(
    policy: &crate::state::PersistentPolicy,
    secret: &SecretRef,
) -> Option<(GithubUser, Result<Secret, String>)> {
    let spec = policy.definitions().secret(&secret.owner, &secret.name)?;
    let SecretKind::GithubUser(user) = &spec.kind else {
        return None;
    };
    let refresh = crate::secrets::read_source(secret, &spec.source).map_err(|e| e.to_string());
    Some((user.clone(), refresh))
}

/// The client secret of the App `user` signed in through, while its secret is still that
/// App: one stored over it for another server or client never gets the person's tokens,
/// nor do they get its secret.
fn client_secret(policy: &SharedPolicy, user: &GithubUser) -> Result<Secret, MintError> {
    let source = pinned_app_source(policy, user)?;
    crate::secrets::read_source(&user.app, &source).map_err(|e| MintError::SignIn(e.to_string()))
}

/// Where the client secret of the App `user` signed in through is kept, while its secret is
/// still that App; checked without reading it.
fn pinned_app_source(policy: &SharedPolicy, user: &GithubUser) -> Result<SecretSource, MintError> {
    let policy = read(policy);
    let spec = policy
        .definitions()
        .secret(&user.app.owner, &user.app.name)
        .ok_or_else(|| {
            MintError::SignIn(format!("the App {} signed in through is gone", user.app))
        })?;
    match &spec.kind {
        SecretKind::GithubOauthApp(app) if user.signed_in_through(app) => Ok(spec.source.clone()),
        _ => Err(MintError::SignIn(format!(
            "{} is not the App {} signed in through any more",
            user.app, user.login
        ))),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::HashSet;

    use axum::extract::{Path, State};
    use axum::routing::post;
    use axum::{Json, Router};
    use mondenkind_core::{Attachment, Principal, UserId};
    use mondenkind_store::github::GithubOauthAppConfig;
    use mondenkind_store::{Definitions, OwnedSecret, SecretSpec};
    use serde_json::{Value, json};

    use super::*;

    /// What the fake GitHub knows and saw.
    #[derive(Default)]
    pub(crate) struct Fake {
        /// The refresh token GitHub would take now; each renewal rotates it.
        pub(crate) refresh: Mutex<String>,
        pub(crate) renewals: Mutex<u32>,
        /// Bodies of the narrowing requests.
        pub(crate) narrowed: Mutex<Vec<Value>>,
        /// User tokens GitHub no longer takes.
        pub(crate) revoked: Mutex<HashSet<String>>,
        /// How often a user token was checked.
        pub(crate) checks: Mutex<u32>,
    }

    fn form(body: &Bytes) -> HashMap<String, String> {
        form_urlencoded::parse(body).into_owned().collect()
    }

    async fn renew(State(fake): State<Arc<Fake>>, body: Bytes) -> Json<Value> {
        let form = form(&body);
        assert_eq!(form["client_id"], "Iv1.test");
        assert_eq!(form["grant_type"], "refresh_token");
        assert!(!form.contains_key("client_secret"));
        let mut refresh = fake.refresh.lock().unwrap();
        if form["refresh_token"] != *refresh {
            return Json(json!({ "error": "bad_refresh_token" }));
        }
        let n = {
            let mut renewals = fake.renewals.lock().unwrap();
            *renewals += 1;
            *renewals
        };
        *refresh = format!("ghr_{n}");
        Json(json!({
            "access_token": format!("ghu_{n}"),
            "expires_in": 28800,
            "refresh_token": format!("ghr_{n}"),
            "refresh_token_expires_in": 15897600,
            "token_type": "bearer",
        }))
    }

    async fn scoped(
        State(fake): State<Arc<Fake>>,
        Path(client_id): Path<String>,
        headers: http::HeaderMap,
        Json(body): Json<Value>,
    ) -> (http::StatusCode, Json<Value>) {
        assert_eq!(client_id, "Iv1.test");
        let basic =
            base64::engine::general_purpose::STANDARD.encode("Iv1.test:client-secret-value");
        assert_eq!(
            headers[http::header::AUTHORIZATION],
            format!("Basic {basic}")
        );
        let access = body["access_token"].as_str().unwrap().to_owned();
        // GitHub's 404 is for a dead user token and an unknown account alike.
        if fake.revoked.lock().unwrap().contains(&access) || body["target"] == "missing" {
            return (
                http::StatusCode::NOT_FOUND,
                Json(json!({ "message": "Not Found" })),
            );
        }
        let n = {
            let mut narrowed = fake.narrowed.lock().unwrap();
            narrowed.push(body);
            narrowed.len()
        };
        (
            http::StatusCode::OK,
            Json(json!({
                "token": format!("ghu_scoped_{n}"),
                "expires_at": (Timestamp::now() + SignedDuration::from_hours(8)).to_string(),
            })),
        )
    }

    async fn check(
        State(fake): State<Arc<Fake>>,
        headers: http::HeaderMap,
        Json(body): Json<Value>,
    ) -> http::StatusCode {
        let basic =
            base64::engine::general_purpose::STANDARD.encode("Iv1.test:client-secret-value");
        assert_eq!(
            headers[http::header::AUTHORIZATION],
            format!("Basic {basic}")
        );
        *fake.checks.lock().unwrap() += 1;
        if fake
            .revoked
            .lock()
            .unwrap()
            .contains(body["access_token"].as_str().unwrap())
        {
            http::StatusCode::NOT_FOUND
        } else {
            http::StatusCode::OK
        }
    }

    /// Revoking: GitHub takes the token no more.
    async fn revoke(
        State(fake): State<Arc<Fake>>,
        headers: http::HeaderMap,
        Json(body): Json<Value>,
    ) -> http::StatusCode {
        let basic =
            base64::engine::general_purpose::STANDARD.encode("Iv1.test:client-secret-value");
        assert_eq!(
            headers[http::header::AUTHORIZATION],
            format!("Basic {basic}")
        );
        fake.revoked
            .lock()
            .unwrap()
            .insert(body["access_token"].as_str().unwrap().to_owned());
        http::StatusCode::NO_CONTENT
    }

    pub(crate) async fn fake_github() -> (Arc<Fake>, String) {
        let fake = Arc::new(Fake {
            refresh: Mutex::new("ghr_0".into()),
            ..Fake::default()
        });
        let router = Router::new()
            .route("/login/oauth/access_token", post(renew))
            .route("/applications/{client_id}/token/scoped", post(scoped))
            .route(
                "/applications/{client_id}/token",
                post(check).delete(revoke),
            )
            .with_state(fake.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        (fake, format!("http://{address}"))
    }

    fn alice() -> UserId {
        UserId::new("alice").unwrap()
    }

    pub(crate) fn login() -> SecretRef {
        "user:alice/login".parse().unwrap()
    }

    pub(crate) fn github() -> SecretRef {
        "user:alice/github".parse().unwrap()
    }

    pub(crate) fn user() -> GithubUser {
        GithubUser {
            app: login(),
            host: "github.com".into(),
            client_id: "Iv1.test".into(),
            login: "alice-gh".into(),
            user_id: 7,
        }
    }

    /// Stores `value` as alice's `secret`, of `kind`.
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

    pub(crate) fn app_on(host: Option<&str>) -> SecretKind {
        SecretKind::GithubOauthApp(
            GithubOauthApp::from_config(GithubOauthAppConfig {
                client_id: "Iv1.test".into(),
                host: host.map(str::to_owned),
            })
            .unwrap(),
        )
    }

    /// alice keeps the App `login` and is signed in through it as `github`, with the
    /// refresh token the fake GitHub takes.
    async fn minter() -> (Arc<Minter>, Arc<Fake>, SharedPolicy) {
        let (fake, base) = fake_github().await;
        let definitions = Definitions {
            attachments: BTreeMap::from([(Principal::User(alice()), Attachment::default())]),
            ..Definitions::default()
        };
        let policy =
            crate::state::shared_in_memory_with(definitions.policy().unwrap(), definitions);
        store(&policy, &login(), app_on(None), "client-secret-value");
        store(&policy, &github(), SecretKind::GithubUser(user()), "ghr_0");
        let minter = Arc::new(crate::github::tests::test_minter().with_api_base(base));
        (minter, fake, policy)
    }

    fn scope(pairs: &[(&str, &str)]) -> Scope {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn stored_refresh(policy: &SharedPolicy) -> String {
        let policy = read(policy);
        let spec = policy
            .definitions()
            .secret(&github().owner, &github().name)
            .unwrap();
        crate::secrets::read_source(&github(), &spec.source)
            .unwrap()
            .expose()
            .to_owned()
    }

    /// A scope for the whole of `account`.
    fn whole(account: &str) -> Scope {
        let pattern = format!("{account}/*");
        scope(&[("repositories", pattern.as_str())])
    }

    #[tokio::test]
    async fn user_tokens_are_renewed_once_cached_and_narrowed_by_the_scope() {
        let (minter, fake, policy) = minter().await;
        let narrow = scope(&[
            ("repositories", "acme/tot"),
            ("permissions.contents", "read"),
        ]);
        let issued = minter
            .user_token(&policy, &github(), &user(), &narrow)
            .await
            .unwrap();
        assert_eq!(issued.token.expose(), "ghu_scoped_1");
        assert_eq!(
            fake.narrowed.lock().unwrap()[0],
            json!({
                "access_token": "ghu_1",
                "target": "acme",
                "repositories": ["tot"],
                "permissions": { "contents": "read" },
            })
        );
        // GitHub rotated the refresh token, and its successor is what is kept now.
        assert_eq!(*fake.renewals.lock().unwrap(), 1);
        assert_eq!(stored_refresh(&policy), "ghr_1");
        let kept = read(&policy).store().owned_secrets().unwrap();
        let kept = kept.iter().find(|s| s.name.as_str() == "github").unwrap();
        assert_eq!(
            crate::secrets::read_source(&github(), &kept.spec.source)
                .unwrap()
                .expose(),
            "ghr_1"
        );

        // The same again: from the cache.
        let again = minter
            .user_token(&policy, &github(), &user(), &narrow)
            .await
            .unwrap();
        assert_eq!(again.token.expose(), "ghu_scoped_1");
        assert_eq!(fake.narrowed.lock().unwrap().len(), 1);

        // Another account, the whole of it (`owner/*`), from the same user token: no
        // renewal.
        let account = minter
            .user_token(&policy, &github(), &user(), &whole("nomeaning777"))
            .await
            .unwrap();
        assert_eq!(account.token.expose(), "ghu_scoped_2");
        assert_eq!(
            fake.narrowed.lock().unwrap()[1],
            json!({ "access_token": "ghu_1", "target": "nomeaning777" })
        );

        // The empty scope: the user token itself, narrowed to nothing.
        let own = minter
            .user_token(&policy, &github(), &user(), &Scope::new())
            .await
            .unwrap();
        assert_eq!(own.token.expose(), "ghu_1");
        assert_eq!(fake.narrowed.lock().unwrap().len(), 2);
        assert_eq!(*fake.renewals.lock().unwrap(), 1);

        // Permissions alone name no account to narrow in.
        assert!(matches!(
            minter
                .user_token(
                    &policy,
                    &github(),
                    &user(),
                    &scope(&[("permissions.contents", "read")])
                )
                .await
                .unwrap_err(),
            MintError::Scope(mondenkind_store::github::ScopeError::PermissionsWithoutRepositories)
        ));
    }

    #[tokio::test]
    async fn a_sign_in_is_never_handed_out() {
        let (minter, fake, policy) = minter().await;
        let mut spec = crate::secrets::spec(&read(&policy), &github())
            .unwrap()
            .clone();
        // Not even one that somehow says it is readable.
        for readable in [false, true] {
            spec.readable = readable;
            let error = crate::secrets::resolve(
                &github(),
                &spec,
                &whole("acme"),
                &minter,
                &Default::default(),
            )
            .await
            .unwrap_err();
            assert!(
                matches!(error, crate::secrets::SecretError::NotReadable(_)),
                "{error}"
            );
        }
        assert_eq!(*fake.renewals.lock().unwrap(), 0);
    }

    #[tokio::test]
    async fn a_sign_in_is_renewed_once_however_many_ask() {
        let (minter, fake, policy) = minter().await;
        let ask = |account: &'static str| {
            let (minter, policy) = (minter.clone(), policy.clone());
            async move {
                minter
                    .user_token(&policy, &github(), &user(), &whole(account))
                    .await
            }
        };
        let (a, b, c) = tokio::join!(ask("acme"), ask("nomeaning777"), ask("other"));
        a.unwrap();
        b.unwrap();
        c.unwrap();
        assert_eq!(*fake.renewals.lock().unwrap(), 1);
        assert_eq!(stored_refresh(&policy), "ghr_1");
    }

    #[tokio::test]
    async fn a_user_token_github_no_longer_takes_is_renewed_and_tried_again() {
        let (minter, fake, policy) = minter().await;
        minter.seed_user_access(
            &github(),
            &user(),
            Secret::new("ghu_seeded".into()),
            Timestamp::now() + SignedDuration::from_hours(8),
        );
        let acme = minter
            .user_token(&policy, &github(), &user(), &whole("acme"))
            .await
            .unwrap();
        // The seed served: nothing renewed.
        assert_eq!(*fake.renewals.lock().unwrap(), 0);
        assert_eq!(
            fake.narrowed.lock().unwrap()[0]["access_token"],
            "ghu_seeded"
        );
        assert_eq!(acme.token.expose(), "ghu_scoped_1");

        // GitHub stops taking it; two requests fail on it at once, and one renewal mends
        // both.
        fake.revoked.lock().unwrap().insert("ghu_seeded".into());
        let ask = |account: &'static str| {
            let (minter, policy) = (minter.clone(), policy.clone());
            async move {
                minter
                    .user_token(&policy, &github(), &user(), &whole(account))
                    .await
            }
        };
        let (a, b) = tokio::join!(ask("other"), ask("nomeaning777"));
        a.unwrap();
        b.unwrap();
        assert_eq!(*fake.renewals.lock().unwrap(), 1);
        let narrowed = fake.narrowed.lock().unwrap().clone();
        assert!(
            narrowed[1..]
                .iter()
                .all(|body| body["access_token"] == "ghu_1")
        );

        // What was made from the user token before is not handed out any more.
        let again = minter
            .user_token(&policy, &github(), &user(), &whole("acme"))
            .await
            .unwrap();
        assert_ne!(again.token.expose(), "ghu_scoped_1");
        assert_eq!(
            fake.narrowed.lock().unwrap().last().unwrap()["access_token"],
            "ghu_1"
        );
        assert_eq!(*fake.renewals.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn an_account_github_does_not_know_renews_nothing() {
        let (minter, fake, policy) = minter().await;
        let acme = minter
            .user_token(&policy, &github(), &user(), &whole("acme"))
            .await
            .unwrap();
        assert_eq!(*fake.renewals.lock().unwrap(), 1);
        // As often as an environment likes: GitHub is asked, the token is good, and the
        // refresh token is left alone.
        for _ in 0..3 {
            let error = minter
                .user_token(&policy, &github(), &user(), &whole("missing"))
                .await
                .unwrap_err();
            assert!(
                matches!(
                    error,
                    MintError::GitHub(GithubError::Refused { status: 404, .. })
                ),
                "{error}"
            );
        }
        assert_eq!(*fake.renewals.lock().unwrap(), 1);
        assert_eq!(*fake.checks.lock().unwrap(), 3);
        assert_eq!(stored_refresh(&policy), "ghr_1");
        // And what was made before still serves.
        let again = minter
            .user_token(&policy, &github(), &user(), &whole("acme"))
            .await
            .unwrap();
        assert_eq!(again.token, acme.token);
    }

    #[tokio::test]
    async fn nothing_goes_to_an_app_other_than_the_one_signed_in_through() {
        let (minter, fake, policy) = minter().await;
        // Whoever keeps the App's secret stores it over, for another server.
        store(
            &policy,
            &login(),
            app_on(Some("evil.example.com")),
            "client-secret-value",
        );
        for scope in [Scope::new(), whole("acme")] {
            let error = minter
                .user_token(&policy, &github(), &user(), &scope)
                .await
                .unwrap_err();
            assert!(matches!(error, MintError::SignIn(_)), "{error}");
            assert!(error.to_string().contains("sign in again"), "{error}");
        }
        assert_eq!(*fake.renewals.lock().unwrap(), 0);
        assert!(fake.narrowed.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_ended_sign_in_asks_to_sign_in_again() {
        let (minter, fake, policy) = minter().await;
        *fake.refresh.lock().unwrap() = "ghr_elsewhere".into();
        let error = minter
            .user_token(&policy, &github(), &user(), &Scope::new())
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("expired or was revoked"),
            "{error}"
        );
        // A sign-in of someone else under the name is not theirs to use.
        let mut other = user();
        other.user_id = 8;
        let error = minter
            .user_token(&policy, &github(), &other, &Scope::new())
            .await
            .unwrap_err();
        assert!(error.to_string().contains("another sign-in"), "{error}");
    }
}
