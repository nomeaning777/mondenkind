//! People signing in to GitHub through a `github-oauth-app`, with the device flow. ProxyBox
//! asks GitHub for a code, the person enters it on GitHub, and ProxyBox, which keeps asking
//! GitHub meanwhile, stores the refresh token it is given as the person's `github-user`
//! secret. The person's CLI only watches: the sign-in goes on without it.
//!
//! The device flow needs no client secret. Only what is undone needs it: a token ProxyBox
//! got and cannot keep is revoked, with the App's client ID and secret.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Full;
use jiff::{SignedDuration, Timestamp};
use mondenkind_api as api;
use mondenkind_core::{Principal, SecretName, SecretRef, UserId};
use mondenkind_store::github::{GithubOauthApp, GithubUser};
use mondenkind_store::{OwnedSecret, SecretKind, SecretSource, SecretSpec};
use serde::Deserialize;
use tracing::{info, warn};

use crate::github::{GithubError, Minter, refusal_detail};
use crate::secrets::Secret;
use crate::state::{SharedPolicy, read, write};

/// The name a sign-in is stored under when none is given: the one `builtin:github` uses.
pub const DEFAULT_NAME: &str = "github";
/// Sign-ins one person may have waiting at once.
const MAX_WAITING: usize = 3;
/// How long a finished sign-in can still be looked at.
const KEEP_FINISHED: SignedDuration = SignedDuration::from_mins(10);
/// The wait between polls when GitHub names none, in seconds.
const DEFAULT_INTERVAL: u64 = 5;
/// What `slow_down` adds to the wait when GitHub names no new one.
const SLOW_DOWN: Duration = Duration::from_secs(5);
/// The shortest wait between polls, whatever GitHub says.
const POLL_FLOOR: Duration = Duration::from_secs(1);
const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
const EXPIRED: &str = "the code expired before it was entered; sign in again";

/// The sign-ins under way and just finished.
pub struct Logins {
    policy: SharedPolicy,
    github: Arc<Minter>,
    poll_floor: Duration,
    logins: Mutex<HashMap<String, Login>>,
}

impl std::fmt::Debug for Logins {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Logins").finish_non_exhaustive()
    }
}

struct Login {
    by: UserId,
    view: api::GithubLogin,
    finished_at: Option<Timestamp>,
}

/// Why a sign-in could not start.
#[derive(Debug, thiserror::Error)]
pub enum LoginError {
    #[error("{by} has {MAX_WAITING} sign-ins waiting already; finish or let one expire")]
    TooMany { by: UserId },
    /// GitHub would not start one: an unknown client ID, the device flow turned off.
    #[error("GitHub would not start the sign-in: {0}")]
    Refused(String),
    #[error(transparent)]
    Github(#[from] GithubError),
}

/// What GitHub gives to start the device flow.
#[derive(Deserialize)]
struct DeviceCode {
    device_code: String,
    user_code: String,
    verification_uri: String,
    expires_in: u64,
    #[serde(default)]
    interval: Option<u64>,
}

/// What a poll for the token tells.
enum Poll {
    Pending,
    /// Wait longer: this many seconds, if GitHub says.
    SlowDown(Option<u64>),
    Granted {
        access: Secret,
        /// How long `access` lasts, in seconds, if GitHub says.
        expires_in: Option<u64>,
        refresh: Option<Secret>,
    },
    /// The sign-in is over without a token, for this reason.
    Over(String),
}

/// Who signed in.
#[derive(Deserialize)]
struct Account {
    login: String,
    id: u64,
}

impl Logins {
    pub fn new(policy: SharedPolicy, github: Arc<Minter>) -> Self {
        Self {
            policy,
            github,
            poll_floor: POLL_FLOOR,
            logins: Mutex::new(HashMap::new()),
        }
    }

    /// Polls as often as GitHub lets, with no floor; for tests.
    #[cfg(test)]
    fn polling_freely(mut self) -> Self {
        self.poll_floor = Duration::from_millis(10);
        self
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, Login>> {
        self.logins.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Starts `by` signing in through `app` (the secret `app_ref`), to be stored as their
    /// secret `name`. Checking that they may use the App is the caller's.
    pub async fn start(
        self: &Arc<Self>,
        by: UserId,
        app_ref: SecretRef,
        app: GithubOauthApp,
        name: SecretName,
    ) -> Result<api::GithubLogin, LoginError> {
        {
            let mut logins = self.lock();
            prune(&mut logins, Timestamp::now());
            let waiting = logins
                .values()
                .filter(|l| l.by == by && l.view.state == api::GithubLoginState::Waiting)
                .count();
            if waiting >= MAX_WAITING {
                return Err(LoginError::TooMany { by });
            }
        }
        let device = self.device_code(&app).await?;
        let id = uuid::Uuid::new_v4().simple().to_string();
        let secret = SecretRef::new(Principal::User(by.clone()), name);
        let view = api::GithubLogin {
            id: id.clone(),
            state: api::GithubLoginState::Waiting,
            user_code: device.user_code.clone(),
            verification_uri: device.verification_uri.clone(),
            expires_at: Timestamp::now()
                + SignedDuration::from_secs(device.expires_in.try_into().unwrap_or(i64::MAX)),
            secret: secret.to_string(),
            login: None,
            reason: None,
            replaced: None,
        };
        info!(%by, app = %app_ref, %secret, github = %app.host, sign_in = %id, "GitHub sign-in started");
        self.lock().insert(
            id.clone(),
            Login {
                by,
                view: view.clone(),
                finished_at: None,
            },
        );
        tokio::spawn(self.clone().wait(id, app_ref, app, secret, device));
        Ok(view)
    }

    /// The sign-in `id`, if `by` started it.
    pub fn view(&self, id: &str, by: &UserId) -> Option<api::GithubLogin> {
        let mut logins = self.lock();
        prune(&mut logins, Timestamp::now());
        logins
            .get(id)
            .filter(|login| login.by == *by)
            .map(|login| login.view.clone())
    }

    /// Asks GitHub for the token until the person enters the code, refuses, or the code
    /// expires, then stores what came of it.
    async fn wait(
        self: Arc<Self>,
        id: String,
        app_ref: SecretRef,
        app: GithubOauthApp,
        secret: SecretRef,
        device: DeviceCode,
    ) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(device.expires_in);
        let mut interval =
            Duration::from_secs(device.interval.unwrap_or(DEFAULT_INTERVAL)).max(self.poll_floor);
        let outcome = loop {
            tokio::time::sleep(interval).await;
            if tokio::time::Instant::now() >= deadline {
                break Err(EXPIRED.to_owned());
            }
            match self.poll(&app, &device.device_code).await {
                Ok(Poll::Pending) => {}
                Ok(Poll::SlowDown(next)) => {
                    interval = next
                        .map(Duration::from_secs)
                        .unwrap_or(interval + SLOW_DOWN)
                        .max(self.poll_floor);
                }
                Ok(Poll::Granted {
                    access,
                    expires_in,
                    refresh,
                }) => {
                    break self
                        .finish(&app_ref, &app, &secret, access, expires_in, refresh)
                        .await;
                }
                Ok(Poll::Over(reason)) => break Err(reason),
                // GitHub not answering is no answer; the code is still good until it expires.
                Err(error) => {
                    warn!(%secret, %error, "GitHub did not answer a sign-in poll; asking again");
                }
            }
        };
        let mut logins = self.lock();
        let Some(login) = logins.get_mut(&id) else {
            return;
        };
        login.finished_at = Some(Timestamp::now());
        match outcome {
            Ok((account, replaced)) => {
                info!(%secret, login = %account, "GitHub sign-in stored");
                login.view.state = api::GithubLoginState::Done;
                login.view.login = Some(account);
                login.view.replaced = replaced;
            }
            Err(reason) => {
                info!(%secret, %reason, "GitHub sign-in failed");
                login.view.state = api::GithubLoginState::Failed;
                login.view.reason = Some(reason);
            }
        }
    }

    async fn device_code(&self, app: &GithubOauthApp) -> Result<DeviceCode, LoginError> {
        let url = format!("{}/login/device/code", self.github.web_base_of(app));
        let (status, bytes) = self
            .github
            .send(form_post(&url, &[("client_id", &app.client_id)]))
            .await?;
        if !status.is_success() {
            return Err(LoginError::Refused(format!(
                "{}: {}",
                status.as_u16(),
                refusal_detail(&bytes)
            )));
        }
        if let Some(error) = oauth_error(&bytes) {
            return Err(LoginError::Refused(match error.as_str() {
                "device_flow_disabled" => {
                    "the App does not allow the device flow; turn on Enable Device Flow in its settings"
                        .to_owned()
                }
                _ => error,
            }));
        }
        serde_json::from_slice(&bytes)
            .map_err(|e| LoginError::Github(GithubError::Answer(e.to_string())))
    }

    async fn poll(&self, app: &GithubOauthApp, device_code: &str) -> Result<Poll, GithubError> {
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
            #[serde(default)]
            interval: Option<u64>,
        }
        let url = format!("{}/login/oauth/access_token", self.github.web_base_of(app));
        let (status, bytes) = self
            .github
            .send(form_post(
                &url,
                &[
                    ("client_id", &app.client_id),
                    ("device_code", device_code),
                    ("grant_type", DEVICE_GRANT),
                ],
            ))
            .await?;
        if !status.is_success() {
            return Err(GithubError::Refused {
                status: status.as_u16(),
                detail: refusal_detail(&bytes),
            });
        }
        let answer: Answer =
            serde_json::from_slice(&bytes).map_err(|e| GithubError::Answer(e.to_string()))?;
        Ok(match answer.error.as_deref() {
            None => match answer.access_token {
                Some(access) => Poll::Granted {
                    access: Secret::new(access),
                    expires_in: answer.expires_in,
                    refresh: answer.refresh_token.map(Secret::new),
                },
                None => Poll::Over("GitHub's answer holds no token".to_owned()),
            },
            Some("authorization_pending") => Poll::Pending,
            Some("slow_down") => Poll::SlowDown(answer.interval),
            // The documentation spells it both ways.
            Some("expired_token" | "token_expired") => Poll::Over(EXPIRED.to_owned()),
            Some("access_denied") => Poll::Over("the sign-in was cancelled on GitHub".to_owned()),
            Some(other) => Poll::Over(match answer.error_description {
                Some(description) => format!("GitHub refused the sign-in: {other}: {description}"),
                None => format!("GitHub refused the sign-in: {other}"),
            }),
        })
    }

    /// Stores the sign-in as `secret`, and says who signed in and, when it replaced one, how
    /// ending that one on GitHub went; a token that cannot be kept is revoked.
    async fn finish(
        &self,
        app_ref: &SecretRef,
        app: &GithubOauthApp,
        secret: &SecretRef,
        access: Secret,
        expires_in: Option<u64>,
        refresh: Option<Secret>,
    ) -> Result<(String, Option<api::SignInEnd>), String> {
        let Some(refresh) = refresh else {
            self.revoke(app_ref, app, &access).await;
            return Err(
                "the App's user tokens do not expire, and ProxyBox keeps only tokens it can renew; turn on user token expiration in the App's optional features, then sign in again"
                    .to_owned(),
            );
        };
        let account = match self.who(app, &access).await {
            Ok(account) => account,
            Err(error) => {
                self.revoke(app_ref, app, &access).await;
                return Err(format!("GitHub did not say who signed in: {error}"));
            }
        };
        let Some(vault) = crate::secrets::vault() else {
            self.revoke(app_ref, app, &access).await;
            return Err(
                "ProxyBox keeps no owners' secrets ([secrets] key_file is not configured)"
                    .to_owned(),
            );
        };
        let Principal::User(by) = &secret.owner else {
            unreachable!("a sign-in is stored for the person");
        };
        let (nonce, sealed) = vault.seal(secret, refresh.expose());
        let user = GithubUser {
            app: app_ref.clone(),
            host: app.host.clone(),
            client_id: app.client_id.clone(),
            login: account.login.clone(),
            user_id: account.id,
        };
        let owned = OwnedSecret {
            owner: secret.owner.clone(),
            name: secret.name.clone(),
            spec: SecretSpec {
                kind: SecretKind::GithubUser(user.clone()),
                source: SecretSource::Stored { nonce, sealed },
                description: format!("{} on {}", account.login, app.host),
                readable: false,
            },
            updated_at: Timestamp::now(),
            updated_by: by.clone(),
        };
        // A sign-in this replaces is not renewed meanwhile: it is ended below.
        let held = self.github.hold_sign_in(secret).await;
        let stored = {
            let mut policy = write(&self.policy);
            // Checked when the sign-in started, and again now that it is stored: another
            // secret may have taken the name meanwhile.
            match other_secret_at(&policy, secret) {
                Some(kind) => Err(taken(secret, kind)),
                None => {
                    let replaced = crate::github_user::sign_in_at(&policy, secret);
                    policy
                        .put_owned_secret(owned)
                        .map(|()| replaced)
                        .map_err(|e| format!("the sign-in could not be stored: {e}"))
                }
            }
        };
        let replaced = match stored {
            Ok(replaced) => replaced,
            Err(reason) => {
                drop(held);
                self.revoke(app_ref, app, &access).await;
                return Err(reason);
            }
        };
        let old_tokens = self.github.take_tokens(secret);
        // The token the sign-in came with serves first, so that nothing is renewed yet.
        if let Some(lasts) = expires_in.and_then(|s| i64::try_from(s).ok()) {
            self.github.seed_user_access(
                secret,
                &user,
                access,
                Timestamp::now() + SignedDuration::from_secs(lasts),
            );
        }
        drop(held);
        let replaced = match replaced {
            Some((old, refresh)) => Some(
                self.github
                    .end_sign_in(&self.policy, &old, refresh, old_tokens)
                    .await,
            ),
            None => None,
        };
        Ok((account.login, replaced))
    }

    /// Who `access` is a token of.
    async fn who(&self, app: &GithubOauthApp, access: &Secret) -> Result<Account, GithubError> {
        let request = http::Request::get(format!("{}/user", self.github.api_base_of(app)))
            .header(
                http::header::AUTHORIZATION,
                format!("Bearer {}", access.expose()),
            )
            .header(http::header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .header(http::header::USER_AGENT, "mondenkind")
            .body(Full::new(Bytes::new()))
            .expect("static request parts");
        let (status, bytes) = self.github.send(request).await?;
        if !status.is_success() {
            return Err(GithubError::Refused {
                status: status.as_u16(),
                detail: refusal_detail(&bytes),
            });
        }
        serde_json::from_slice(&bytes).map_err(|e| GithubError::Answer(e.to_string()))
    }

    /// Revokes the user token `access`, a token of `app`, with the App's client ID and
    /// secret. The secret is `app_ref`'s only while `app_ref` is still that App: one stored
    /// over it, for another server or client, is never sent to `app`'s. A failure is logged:
    /// the token still expires on its own.
    pub(crate) async fn revoke(&self, app_ref: &SecretRef, app: &GithubOauthApp, access: &Secret) {
        let source = read(&self.policy)
            .definitions()
            .secret(&app_ref.owner, &app_ref.name)
            .and_then(|spec| match &spec.kind {
                SecretKind::GithubOauthApp(now) if now == app => Some(spec.source.clone()),
                _ => None,
            });
        let Some(source) = source else {
            warn!(app = %app_ref, "a user token was not revoked: the App's secret is gone or is another App now");
            return;
        };
        let client_secret = match crate::secrets::read_source(app_ref, &source) {
            Ok(value) => value,
            Err(error) => {
                warn!(app = %app_ref, %error, "a user token was not revoked");
                return;
            }
        };
        match self
            .github
            .revoke_user_token(app, &client_secret, access)
            .await
        {
            Ok(()) => info!(app = %app_ref, "user token revoked"),
            Err(error) => warn!(app = %app_ref, %error, "a user token was not revoked"),
        }
    }

    /// The minter the sign-ins' tokens come from.
    pub(crate) fn github(&self) -> &Arc<Minter> {
        &self.github
    }
}

/// The kind of the secret already at `secret` when it is no sign-in, which a sign-in would
/// destroy; a sign-in replaces only a sign-in.
pub fn other_secret_at(
    policy: &crate::state::PersistentPolicy,
    secret: &SecretRef,
) -> Option<&'static str> {
    policy
        .definitions()
        .secret(&secret.owner, &secret.name)
        .map(|spec| &spec.kind)
        .filter(|kind| !matches!(kind, SecretKind::GithubUser(_)))
        .map(SecretKind::name)
}

/// Why a sign-in is not stored at `secret`, which holds a `kind` already.
pub fn taken(secret: &SecretRef, kind: &str) -> String {
    format!(
        "{secret} is a {kind} already; sign in under another name (--name), or remove it first (mondenkind user secret rm {})",
        secret.name
    )
}

/// Forgets sign-ins finished long enough ago.
fn prune(logins: &mut HashMap<String, Login>, now: Timestamp) {
    logins.retain(|_, login| {
        login
            .finished_at
            .is_none_or(|at| now.duration_since(at) < KEEP_FINISHED)
    });
}

/// A form POST asking for JSON back, as GitHub's sign-in endpoints take it.
pub(crate) fn form_post(url: &str, pairs: &[(&str, &str)]) -> http::Request<Full<Bytes>> {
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

/// The OAuth `error` of an answer that is one.
fn oauth_error(bytes: &[u8]) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let error = value.get("error")?.as_str()?;
    Some(
        match value.get("error_description").and_then(|d| d.as_str()) {
            Some(description) => format!("{error}: {description}"),
            None => error.to_owned(),
        },
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use axum::extract::{Path, State};
    use axum::routing::{delete, get, post};
    use axum::{Json, Router};
    use base64::Engine;
    use mondenkind_core::Attachment;
    use mondenkind_store::Definitions;
    use mondenkind_store::github::GithubOauthAppConfig;
    use serde_json::{Value, json};

    use super::*;

    /// How the fake GitHub ends a sign-in, after one `authorization_pending` and one
    /// `slow_down`.
    #[derive(Clone, Copy, Default, PartialEq, Eq)]
    enum Ending {
        #[default]
        Grant,
        /// A token that does not expire, so no refresh token.
        NoRefresh,
        Deny,
        /// Never: the code is never entered.
        Never,
    }

    #[derive(Default)]
    struct Fake {
        ending: Mutex<Ending>,
        polls: Mutex<u32>,
        /// Sign-ins granted so far.
        grants: Mutex<u32>,
        /// The refresh tokens renewals used up.
        renewed: Mutex<Vec<String>>,
        /// GitHub fails renewals.
        renewals_fail: Mutex<bool>,
        /// Authorization header and body of each revocation.
        revoked: Mutex<Vec<(String, Value)>>,
    }

    /// A form body, as GitHub's sign-in endpoints take it.
    fn form(body: &Bytes) -> HashMap<String, String> {
        form_urlencoded::parse(body).into_owned().collect()
    }

    async fn device_code(body: Bytes) -> Json<Value> {
        let form = form(&body);
        assert_eq!(form["client_id"], "Iv1.test");
        Json(json!({
            "device_code": "dc-1",
            "user_code": "WDJB-MJHT",
            "verification_uri": "https://github.com/login/device",
            "expires_in": 900,
            "interval": 0,
        }))
    }

    async fn access_token(
        State(fake): State<Arc<Fake>>,
        body: Bytes,
    ) -> Result<Json<Value>, http::StatusCode> {
        let form = form(&body);
        assert_eq!(form["client_id"], "Iv1.test");
        // Never a client secret: the device flow does without.
        assert!(!form.contains_key("client_secret"));
        if form["grant_type"] == "refresh_token" {
            if *fake.renewals_fail.lock().unwrap() {
                return Err(http::StatusCode::BAD_GATEWAY);
            }
            fake.renewed
                .lock()
                .unwrap()
                .push(form["refresh_token"].clone());
            return Ok(Json(json!({
                "access_token": "ghu_renewed",
                "expires_in": 28800,
                "refresh_token": "ghr_renewed",
                "token_type": "bearer",
            })));
        }
        assert_eq!(form["device_code"], "dc-1");
        assert_eq!(form["grant_type"], DEVICE_GRANT);
        let n = {
            let mut polls = fake.polls.lock().unwrap();
            *polls += 1;
            *polls
        };
        let ending = *fake.ending.lock().unwrap();
        Ok(Json(match (n, ending) {
            (_, Ending::Never) | (1, _) => json!({ "error": "authorization_pending" }),
            (2, _) => json!({ "error": "slow_down", "interval": 0 }),
            (_, Ending::Grant) => {
                let n = {
                    let mut grants = fake.grants.lock().unwrap();
                    *grants += 1;
                    *grants
                };
                json!({
                    "access_token": format!("ghu_{n}"),
                    "expires_in": 28800,
                    "refresh_token": format!("ghr_{n}"),
                    "refresh_token_expires_in": 15897600,
                    "token_type": "bearer",
                    "scope": "",
                })
            }
            (_, Ending::NoRefresh) => {
                json!({ "access_token": "ghu_1", "token_type": "bearer", "scope": "" })
            }
            (_, Ending::Deny) => json!({ "error": "access_denied" }),
        }))
    }

    async fn user(headers: http::HeaderMap) -> Json<Value> {
        let authorization = headers[http::header::AUTHORIZATION].to_str().unwrap();
        assert!(authorization.starts_with("Bearer ghu_"), "{authorization}");
        Json(json!({ "login": "alice-gh", "id": 7 }))
    }

    async fn revoke_token(
        State(fake): State<Arc<Fake>>,
        Path(client_id): Path<String>,
        headers: http::HeaderMap,
        Json(body): Json<Value>,
    ) -> http::StatusCode {
        assert_eq!(client_id, "Iv1.test");
        let authorization = headers[http::header::AUTHORIZATION]
            .to_str()
            .unwrap()
            .to_owned();
        fake.revoked.lock().unwrap().push((authorization, body));
        http::StatusCode::NO_CONTENT
    }

    async fn fake_github() -> (Arc<Fake>, String) {
        let fake = Arc::new(Fake::default());
        let router = Router::new()
            .route("/login/device/code", post(device_code))
            .route("/login/oauth/access_token", post(access_token))
            .route("/user", get(user))
            .route("/applications/{client_id}/token", delete(revoke_token))
            .with_state(fake.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        (fake, format!("http://{address}"))
    }

    fn alice() -> UserId {
        UserId::new("alice").unwrap()
    }

    fn app() -> GithubOauthApp {
        GithubOauthApp::from_config(GithubOauthAppConfig {
            client_id: "Iv1.test".into(),
            host: None,
        })
        .unwrap()
    }

    /// alice, who keeps the App `user:alice/login` with its client secret in a file.
    async fn logins() -> (Arc<Logins>, Arc<Fake>, SharedPolicy) {
        crate::secrets::test_vault();
        let (fake, base) = fake_github().await;
        let client_secret =
            std::env::temp_dir().join(format!("mondenkind-client-secret-{}", uuid::Uuid::new_v4()));
        std::fs::write(&client_secret, "client-secret-value\n").unwrap();
        let owner = Principal::User(alice());
        let definitions = Definitions {
            attachments: BTreeMap::from([(owner.clone(), Attachment::default())]),
            secrets: BTreeMap::from([(
                owner,
                BTreeMap::from([(
                    SecretName::new("login").unwrap(),
                    SecretSpec {
                        kind: SecretKind::GithubOauthApp(app()),
                        source: SecretSource::File(client_secret),
                        description: String::new(),
                        readable: false,
                    },
                )]),
            )]),
            ..Definitions::default()
        };
        let policy =
            crate::state::shared_in_memory_with(definitions.policy().unwrap(), definitions);
        let minter = Arc::new(crate::github::tests::test_minter().with_api_base(base));
        let logins = Arc::new(Logins::new(policy.clone(), minter).polling_freely());
        (logins, fake, policy)
    }

    async fn start(logins: &Arc<Logins>, name: &str) -> api::GithubLogin {
        logins
            .start(
                alice(),
                "user:alice/login".parse().unwrap(),
                app(),
                SecretName::new(name).unwrap(),
            )
            .await
            .unwrap()
    }

    async fn finished(logins: &Logins, id: &str) -> api::GithubLogin {
        for _ in 0..500 {
            let view = logins.view(id, &alice()).unwrap();
            if view.state != api::GithubLoginState::Waiting {
                return view;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the sign-in never finished");
    }

    #[tokio::test]
    async fn a_sign_in_is_stored_as_the_persons_refresh_token() {
        let (logins, fake, policy) = logins().await;
        let started = start(&logins, "github").await;
        assert_eq!(started.state, api::GithubLoginState::Waiting);
        assert_eq!(started.user_code, "WDJB-MJHT");
        assert_eq!(started.verification_uri, "https://github.com/login/device");
        assert_eq!(started.secret, "user:alice/github");
        // Only who started it sees it.
        assert_eq!(logins.view(&started.id, &UserId::new("bob").unwrap()), None);

        let done = finished(&logins, &started.id).await;
        assert_eq!(done.state, api::GithubLoginState::Done, "{done:?}");
        assert_eq!(done.login.as_deref(), Some("alice-gh"));
        assert_eq!(done.replaced, None);
        // Pending, slowed down, granted.
        assert_eq!(*fake.polls.lock().unwrap(), 3);
        assert!(fake.revoked.lock().unwrap().is_empty());

        {
            let policy = read(&policy);
            let secret: SecretRef = "user:alice/github".parse().unwrap();
            let spec = crate::secrets::spec(&policy, &secret).unwrap();
            let SecretKind::GithubUser(user) = &spec.kind else {
                panic!("{:?}", spec.kind);
            };
            assert_eq!(user.app.to_string(), "user:alice/login");
            assert!(user.signed_in_through(&app()));
            assert_eq!((user.login.as_str(), user.user_id), ("alice-gh", 7));
            assert_eq!(spec.description, "alice-gh on github.com");
            assert_eq!(
                crate::secrets::read_source(&secret, &spec.source)
                    .unwrap()
                    .expose(),
                "ghr_1"
            );
            let trail = policy
                .store()
                .audit_since(Timestamp::now() - SignedDuration::from_hours(1), None)
                .unwrap();
            assert!(trail.iter().any(|e| e.kind == "secret.stored"));
        }

        // Signing in again replaces the sign-in, and ends the one before on GitHub: its
        // refresh token is used up, and its user tokens, the one that gives too, revoked.
        let again = start(&logins, "github").await;
        let again = finished(&logins, &again.id).await;
        assert_eq!(again.state, api::GithubLoginState::Done);
        assert_eq!(
            again.replaced,
            Some(api::SignInEnd {
                state: api::SignInEndState::Ended,
                reason: None,
                service: api::SignInService::Github,
            })
        );
        assert_eq!(*fake.renewed.lock().unwrap(), ["ghr_1"]);
        let revoked: Vec<Value> = fake
            .revoked
            .lock()
            .unwrap()
            .iter()
            .map(|(_, body)| body["access_token"].clone())
            .collect();
        assert_eq!(revoked, [json!("ghu_1"), json!("ghu_renewed")]);
        {
            let policy = read(&policy);
            let secret: SecretRef = "user:alice/github".parse().unwrap();
            let spec = crate::secrets::spec(&policy, &secret).unwrap();
            assert_eq!(
                crate::secrets::read_source(&secret, &spec.source)
                    .unwrap()
                    .expose(),
                "ghr_2"
            );
        }

        // The one before cannot be ended: the sign-in is still stored, and says so.
        *fake.renewals_fail.lock().unwrap() = true;
        let third = start(&logins, "github").await;
        let third = finished(&logins, &third.id).await;
        assert_eq!(third.state, api::GithubLoginState::Done);
        let replaced = third.replaced.unwrap();
        assert_eq!(replaced.state, api::SignInEndState::Alive);
        assert!(
            replaced
                .reason
                .as_deref()
                .unwrap()
                .ends_with("end it on GitHub: https://github.com/settings/apps/authorizations"),
            "{replaced:?}"
        );
    }

    #[tokio::test]
    async fn a_sign_in_never_destroys_another_secret_of_that_name() {
        let (logins, fake, policy) = logins().await;
        let secret: SecretRef = "user:alice/github".parse().unwrap();
        // Her token takes the name while she signs in.
        let started = start(&logins, "github").await;
        let (nonce, sealed) = crate::secrets::test_vault().seal(&secret, "ghp_alice");
        write(&policy)
            .put_owned_secret(OwnedSecret {
                owner: secret.owner.clone(),
                name: secret.name.clone(),
                spec: SecretSpec {
                    kind: SecretKind::GithubToken,
                    source: SecretSource::Stored { nonce, sealed },
                    description: String::new(),
                    readable: false,
                },
                updated_at: Timestamp::now(),
                updated_by: alice(),
            })
            .unwrap();
        let failed = finished(&logins, &started.id).await;
        assert_eq!(failed.state, api::GithubLoginState::Failed);
        assert!(
            failed
                .reason
                .as_deref()
                .unwrap()
                .contains("is a github-token already"),
            "{failed:?}"
        );
        // The token GitHub gave is undone; hers is as she left it.
        assert_eq!(fake.revoked.lock().unwrap().len(), 1);
        let policy = read(&policy);
        let spec = crate::secrets::spec(&policy, &secret).unwrap();
        assert_eq!(spec.kind, SecretKind::GithubToken);
        assert_eq!(
            crate::secrets::read_source(&secret, &spec.source)
                .unwrap()
                .expose(),
            "ghp_alice"
        );
    }

    #[tokio::test]
    async fn an_apps_secret_goes_only_to_the_app_it_is() {
        let (logins, fake, _policy) = logins().await;
        // `user:alice/login` is the App Iv1.test on github.com; a token of another App, or
        // of the same client on another server, never gets its client secret.
        let other_server = GithubOauthApp::from_config(GithubOauthAppConfig {
            client_id: "Iv1.test".into(),
            host: Some("evil.example.com".into()),
        })
        .unwrap();
        let other_client = GithubOauthApp::from_config(GithubOauthAppConfig {
            client_id: "Iv1.other".into(),
            host: None,
        })
        .unwrap();
        let app_ref: SecretRef = "user:alice/login".parse().unwrap();
        let token = Secret::new("ghu_1".into());
        logins.revoke(&app_ref, &other_server, &token).await;
        logins.revoke(&app_ref, &other_client, &token).await;
        assert!(fake.revoked.lock().unwrap().is_empty());
        logins.revoke(&app_ref, &app(), &token).await;
        assert_eq!(fake.revoked.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_token_that_cannot_be_renewed_is_revoked_and_not_kept() {
        let (logins, fake, policy) = logins().await;
        *fake.ending.lock().unwrap() = Ending::NoRefresh;
        let started = start(&logins, "github").await;
        let failed = finished(&logins, &started.id).await;
        assert_eq!(failed.state, api::GithubLoginState::Failed);
        assert!(
            failed.reason.as_deref().unwrap().contains("do not expire"),
            "{failed:?}"
        );
        let revoked = fake.revoked.lock().unwrap().clone();
        let basic =
            base64::engine::general_purpose::STANDARD.encode("Iv1.test:client-secret-value");
        assert_eq!(
            revoked,
            [(format!("Basic {basic}"), json!({ "access_token": "ghu_1" }))]
        );
        let secret: SecretRef = "user:alice/github".parse().unwrap();
        assert!(crate::secrets::spec(&read(&policy), &secret).is_err());
    }

    #[tokio::test]
    async fn a_cancelled_sign_in_says_so_and_waiting_ones_are_few() {
        let (logins, fake, _policy) = logins().await;
        *fake.ending.lock().unwrap() = Ending::Deny;
        let started = start(&logins, "github").await;
        let failed = finished(&logins, &started.id).await;
        assert_eq!(
            failed.reason.as_deref(),
            Some("the sign-in was cancelled on GitHub")
        );

        *fake.ending.lock().unwrap() = Ending::Never;
        for _ in 0..MAX_WAITING {
            start(&logins, "github").await;
        }
        let error = logins
            .start(
                alice(),
                "user:alice/login".parse().unwrap(),
                app(),
                SecretName::new("github").unwrap(),
            )
            .await
            .unwrap_err();
        assert!(matches!(error, LoginError::TooMany { .. }), "{error}");
    }
}
