//! People signing in to Slack through a `slack-oauth-app`: Slack's OAuth v2 for user scopes
//! alone, Slack sending the browser back to the app's `redirect_uri`, an `https://` one, from
//! which the person pastes the address.
//!
//! ProxyBox starts the sign-in and keeps its `state`; the CLI opens the authorization URL and
//! hands back the code Slack redirects with; ProxyBox trades it for the person's user token
//! with the client secret, and stores it as their `slack-user` secret: the user token, or the
//! refresh token where the app has token rotation on. Neither passes through the CLI.
//!
//! Slack gives a person one user token for an app, the same again when they sign in through
//! it again, with the scopes of both sign-ins. So a sign-in replaced is not ended on Slack, as
//! that would end the one replacing it; and a sign-in is ended on Slack when it is removed,
//! unless another of the person's holds the same token.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use jiff::{SignedDuration, Timestamp};
use mondenkind_api as api;
use mondenkind_core::{Principal, SecretName, SecretRef, UserId};
use mondenkind_store::slack::{SlackOauthApp, SlackUser};
use mondenkind_store::{OwnedSecret, SecretKind, SecretSource, SecretSpec};
use tracing::{info, warn};

use crate::oauth::random_token;
use crate::secrets::Secret;
use crate::slack::{AUTHORIZATION_URL, Exchanged, Slack};
use crate::state::{PersistentPolicy, SharedPolicy, read, write};

/// The name a sign-in is stored under when none is given: the one `builtin:slack` uses.
pub const DEFAULT_NAME: &str = "slack";
/// Sign-ins one person may have waiting at once.
const MAX_WAITING: usize = 3;
/// How long a sign-in waits for its code: the ten minutes Slack's codes last, the person
/// signing in and pasting the address meanwhile.
const WAIT_FOR_CODE: SignedDuration = SignedDuration::from_mins(10);
/// How long a finished sign-in can still be looked at.
const KEEP_FINISHED: SignedDuration = SignedDuration::from_mins(10);
/// How long the user tokens of an app with token rotation last.
const ROTATING_LIFETIME: &str = "12 hours";

/// The sign-ins under way and just finished.
pub struct Logins {
    policy: SharedPolicy,
    slack: Arc<Slack>,
    logins: Mutex<HashMap<String, Login>>,
}

impl std::fmt::Debug for Logins {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Logins").finish_non_exhaustive()
    }
}

struct Login {
    by: UserId,
    view: api::SlackLogin,
    finished_at: Option<Timestamp>,
    /// What the code is traded with; taken out with the one code a sign-in accepts.
    pending: Option<Pending>,
}

/// What a sign-in waiting for its code keeps for trading it.
struct Pending {
    app_ref: SecretRef,
    app: SlackOauthApp,
    state: String,
    asked: Vec<String>,
}

/// Why a sign-in could not start.
#[derive(Debug, thiserror::Error)]
pub enum LoginError {
    #[error("{by} has {MAX_WAITING} sign-ins waiting already; finish or let one expire")]
    TooMany { by: UserId },
}

/// Why a code is not taken.
#[derive(Debug, thiserror::Error)]
pub enum CodeError {
    #[error("{by} started no sign-in {id}, or it finished long ago")]
    Unknown { by: UserId, id: String },
    #[error("the sign-in took its code already, or stopped waiting for it; sign in again")]
    NotWaiting,
    #[error("the state is not the sign-in's: this answer from Slack is not for it")]
    State,
}

/// What a sign-in that went through gives the person to know.
struct Done {
    user: SlackUser,
    /// The scopes asked for and not given.
    missing: Vec<String>,
}

impl Logins {
    pub fn new(policy: SharedPolicy, slack: Arc<Slack>) -> Self {
        Self {
            policy,
            slack,
            logins: Mutex::new(HashMap::new()),
        }
    }

    /// What calls Slack for the sign-ins, and keeps their user tokens.
    pub fn slack(&self) -> &Arc<Slack> {
        &self.slack
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, Login>> {
        self.logins.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Starts `by` signing in through `app` (the secret `app_ref`), asking for `scopes` (from
    /// [`scopes_to_ask`]), Slack to send them back to the app's `redirect_uri`, and the
    /// sign-in to be stored as their secret `name`. Checking that they may use the app is the
    /// caller's.
    pub fn start(
        &self,
        by: UserId,
        app_ref: SecretRef,
        app: SlackOauthApp,
        name: SecretName,
        scopes: Vec<String>,
    ) -> Result<api::SlackLogin, LoginError> {
        let now = Timestamp::now();
        let mut logins = self.lock();
        prune(&mut logins, now);
        let waiting = logins
            .values()
            .filter(|l| l.by == by && l.view.state == api::SlackLoginState::Waiting)
            .count();
        if waiting >= MAX_WAITING {
            return Err(LoginError::TooMany { by });
        }
        let id = uuid::Uuid::new_v4().simple().to_string();
        let state = random_token();
        let user_scope = scopes.join(",");
        let mut query = form_urlencoded::Serializer::new(String::new());
        query.extend_pairs([
            ("client_id", app.client_id.as_str()),
            ("user_scope", &user_scope),
            ("redirect_uri", &app.redirect_uri),
            ("state", &state),
        ]);
        // A hint, which the person may pass by: what they sign in to is checked once done.
        if let Some(team) = &app.team {
            query.append_pair("team", team);
        }
        let authorization_url = format!("{AUTHORIZATION_URL}?{}", query.finish());
        let secret = SecretRef::new(Principal::User(by.clone()), name);
        let view = api::SlackLogin {
            id: id.clone(),
            state: api::SlackLoginState::Waiting,
            authorization_url,
            redirect_uri: app.redirect_uri.clone(),
            expires_at: now + WAIT_FOR_CODE,
            secret: secret.to_string(),
            account: None,
            scopes: Vec::new(),
            missing: Vec::new(),
            rotating: false,
            reason: None,
        };
        info!(%by, app = %app_ref, %secret, sign_in = %id, %user_scope, "Slack sign-in started");
        logins.insert(
            id,
            Login {
                by,
                view: view.clone(),
                finished_at: None,
                pending: Some(Pending {
                    app_ref,
                    app,
                    state,
                    asked: scopes,
                }),
            },
        );
        Ok(view)
    }

    /// The sign-in `id`, if `by` started it.
    pub fn view(&self, id: &str, by: &UserId) -> Option<api::SlackLogin> {
        let mut logins = self.lock();
        prune(&mut logins, Timestamp::now());
        logins
            .get(id)
            .filter(|login| login.by == *by)
            .map(|login| login.view.clone())
    }

    /// Takes the code Slack sent `by` back with, for their sign-in `id`, if `state` is the
    /// sign-in's and it is still waiting; a sign-in takes one code, and stops waiting with
    /// it. Trades the code for the user token and stores the sign-in, which goes on to the end
    /// should the caller go away meanwhile; says what came of it.
    pub async fn code(
        self: &Arc<Self>,
        id: &str,
        by: &UserId,
        code: String,
        state: &str,
    ) -> Result<api::SlackLogin, CodeError> {
        let (pending, secret) = {
            let mut logins = self.lock();
            prune(&mut logins, Timestamp::now());
            let login = logins
                .get_mut(id)
                .filter(|login| login.by == *by)
                .ok_or_else(|| CodeError::Unknown {
                    by: by.clone(),
                    id: id.to_owned(),
                })?;
            if login.view.state != api::SlackLoginState::Waiting {
                return Err(CodeError::NotWaiting);
            }
            let pending = login.pending.as_ref().expect("a waiting sign-in keeps it");
            if pending.state != state {
                warn!(%by, sign_in = %id, "a Slack sign-in was handed a state that is not its own");
                return Err(CodeError::State);
            }
            login.view.state = api::SlackLoginState::Exchanging;
            let secret: SecretRef = login.view.secret.parse().expect("written from a ref");
            (login.pending.take().expect("checked above"), secret)
        };
        let this = self.clone();
        let id = id.to_owned();
        let finishing = tokio::spawn(async move {
            let outcome = this.finish(&pending, &secret, &code).await;
            this.finished(&id, &secret, outcome)
        });
        Ok(finishing.await.expect("finishing a sign-in does not panic"))
    }

    /// Notes how the sign-in `id` ended; what it looks like now.
    fn finished(
        &self,
        id: &str,
        secret: &SecretRef,
        outcome: Result<Done, String>,
    ) -> api::SlackLogin {
        let mut logins = self.lock();
        let Some(login) = logins.get_mut(id) else {
            unreachable!("a sign-in being finished is not pruned");
        };
        login.finished_at = Some(Timestamp::now());
        match outcome {
            Ok(Done { user, missing }) => {
                info!(%secret, account = user.who(), rotating = user.rotating, "Slack sign-in stored");
                login.view.state = api::SlackLoginState::Done;
                login.view.account = Some(user.who());
                login.view.rotating = user.rotating;
                login.view.scopes = user.scopes;
                login.view.missing = missing;
            }
            Err(reason) => {
                info!(%secret, %reason, "Slack sign-in failed");
                login.view.state = api::SlackLoginState::Failed;
                login.view.reason = Some(reason);
            }
        }
        login.view.clone()
    }

    /// Trades `code` for the user token and stores the sign-in as `secret`. A token Slack
    /// gave for a sign-in that is not kept is revoked, unless another sign-in of the person's
    /// holds it.
    async fn finish(
        &self,
        pending: &Pending,
        secret: &SecretRef,
        code: &str,
    ) -> Result<Done, String> {
        let app = &pending.app;
        // The app as it is now.
        let client_secret = app_secret(&self.policy, &pending.app_ref, app)
            .map_err(|reason| format!("{reason}; sign in again"))?;
        let asked_at = Timestamp::now();
        let exchanged = self
            .slack
            .exchange_code(app, &client_secret, code, &app.redirect_uri)
            .await
            .map_err(|error| format!("the code could not be traded for a token: {error}"))?;
        let user = SlackUser {
            app: pending.app_ref.clone(),
            client_id: app.client_id.clone(),
            user_id: exchanged.user_id.clone(),
            team_id: exchanged.team_id.clone(),
            team_name: exchanged.team_name.clone(),
            enterprise_id: exchanged.enterprise_id.clone(),
            scopes: crate::slack::scopes_of(exchanged.scope.as_deref()),
            rotating: exchanged.refresh_token.is_some(),
        };
        match self.keep(pending, secret, &user, &exchanged, asked_at) {
            Ok(()) => Ok(Done {
                missing: crate::slack::missing(&pending.asked, exchanged.scope.as_deref()),
                user,
            }),
            Err(reason) => {
                self.discard(secret, &user, &exchanged.access_token).await;
                Err(reason)
            }
        }
    }

    /// Stores the sign-in `user` as `secret`, once it is found to be one to keep.
    fn keep(
        &self,
        pending: &Pending,
        secret: &SecretRef,
        user: &SlackUser,
        exchanged: &Exchanged,
        asked_at: Timestamp,
    ) -> Result<(), String> {
        if user.user_id.trim().is_empty() {
            return Err("Slack did not say who signed in".to_owned());
        }
        if user.team_id.is_none() && user.enterprise_id.is_none() {
            return Err("Slack did not say where the person signed in".to_owned());
        }
        if let Some(team) = &pending.app.team
            && !user.is_in(team)
        {
            return Err(format!(
                "the sign-in is to {}, and the app's sign-ins are to {team} alone; sign in again, to that one",
                user.place()
            ));
        }
        let Some(vault) = crate::secrets::vault() else {
            return Err(
                "ProxyBox keeps no owners' secrets ([secrets] key_file is not configured)"
                    .to_owned(),
            );
        };
        let Principal::User(by) = &secret.owner else {
            unreachable!("a sign-in is stored for the person");
        };
        // What is stored: the refresh token with token rotation, the user token without.
        let value = exchanged
            .refresh_token
            .as_ref()
            .unwrap_or(&exchanged.access_token);
        let (nonce, sealed) = vault.seal(secret, value.expose());
        let owned = OwnedSecret {
            owner: secret.owner.clone(),
            name: secret.name.clone(),
            spec: SecretSpec {
                kind: SecretKind::SlackUser(user.clone()),
                source: SecretSource::Stored {
                    nonce: nonce.clone(),
                    sealed,
                },
                description: user.who(),
                readable: false,
            },
            updated_at: Timestamp::now(),
            updated_by: by.clone(),
        };
        let mut policy = write(&self.policy);
        // The app may have gone, or become another, while Slack was asked.
        if app_source(&policy, &pending.app_ref, &pending.app).is_none() {
            return Err(format!(
                "{} is gone, or is another app now; sign in again",
                pending.app_ref
            ));
        }
        // Checked when the sign-in started, and again now that it is stored: another secret
        // may have taken the name meanwhile.
        if let Some(kind) = other_secret_at(&policy, secret) {
            return Err(taken(secret, kind));
        }
        policy
            .put_owned_secret(owned)
            .map_err(|e| format!("the sign-in could not be stored: {e}"))?;
        // A rotating sign-in's user token serves first. Kept under the lock that stored the
        // sign-in, so that removing it, which takes the lock, never comes between the two and
        // leaves the token kept.
        if user.rotating {
            self.slack.seed(
                secret,
                user,
                nonce,
                exchanged.access_token.clone(),
                exchanged.expires_at(asked_at),
            );
        }
        drop(policy);
        Ok(())
    }

    /// Revokes `token`, which Slack gave for the sign-in `user` that is not kept, unless
    /// another sign-in of the person's holds it.
    async fn discard(&self, secret: &SecretRef, user: &SlackUser, token: &Secret) {
        if let Some(other) = shared_with(&read(&self.policy), &secret.owner, user) {
            info!(%secret, %other, "the user token of a sign-in not kept is another sign-in's too, and is not revoked");
            return;
        }
        match self.slack.revoke(token).await {
            Ok(true) => info!(%secret, "the user token of a sign-in not kept is revoked"),
            Ok(false) => {
                warn!(%secret, "Slack did not revoke the user token of a sign-in not kept")
            }
            Err(error) => {
                warn!(%secret, %error, "the user token of a sign-in not kept could not be revoked");
            }
        }
    }

    /// Ends on Slack the sign-in `user` at `secret`, forgotten: revokes its user token
    /// (`value`), unless another sign-in of the person's (`shared`) holds the same one. With
    /// token rotation `value` is the refresh token, which never left ProxyBox and is gone with
    /// the secret, and the user token ProxyBox kept (`kept`) is revoked; one Slack made before
    /// it lapses on its own.
    pub async fn end(
        &self,
        secret: &SecretRef,
        user: &SlackUser,
        value: Result<Secret, String>,
        kept: Option<Secret>,
        shared: Option<SecretRef>,
    ) -> api::SignInEnd {
        let ended = |state, reason: Option<String>| api::SignInEnd {
            state,
            reason,
            service: api::SignInService::Slack,
        };
        if user.rotating {
            let revoked = match &kept {
                Some(token) => match self.slack.revoke(token).await {
                    Ok(revoked) => revoked,
                    Err(error) => {
                        warn!(%secret, %error, "the user token ProxyBox kept could not be revoked");
                        false
                    }
                },
                None => false,
            };
            let kept = if revoked {
                "the user token ProxyBox kept is revoked, and one Slack made before it"
            } else {
                "a user token Slack made from it"
            };
            info!(%secret, account = user.who(), "Slack sign-in forgotten: its refresh token is gone");
            return ended(
                api::SignInEndState::Lapsing,
                Some(format!(
                    "the refresh token, which never left ProxyBox, is forgotten, and {kept} lapses within {ROTATING_LIFETIME}"
                )),
            );
        }
        if let Some(other) = shared {
            info!(%secret, %other, "Slack sign-in forgotten; its user token is another sign-in's too, and is not revoked");
            return ended(
                api::SignInEndState::Alive,
                Some(format!(
                    "{other} holds the same user token, as Slack gives a person one for an app, and still serves; remove it too to end the token"
                )),
            );
        }
        let token = match value {
            Ok(token) => token,
            Err(error) => {
                return ended(
                    api::SignInEndState::Alive,
                    Some(format!(
                        "the user token could not be read to be revoked: {error}"
                    )),
                );
            }
        };
        match self.slack.revoke(&token).await {
            Ok(true) => {
                info!(%secret, account = user.who(), "Slack sign-in ended: its user token is revoked");
                ended(api::SignInEndState::Ended, None)
            }
            Ok(false) => ended(
                api::SignInEndState::Alive,
                Some(
                    "Slack did not say it revoked the user token, which may still work until the app is removed from the person's account on Slack"
                        .to_owned(),
                ),
            ),
            Err(error) => {
                warn!(%secret, %error, "the user token of a Slack sign-in forgotten could not be revoked");
                ended(
                    api::SignInEndState::Alive,
                    Some(format!(
                        "the user token could not be revoked ({error}), and may still work until the app is removed from the person's account on Slack"
                    )),
                )
            }
        }
    }
}

/// The sign-in at `secret`, if it is a Slack sign-in, with its value; read before it is
/// forgotten, to end it with.
pub(crate) fn sign_in_at(
    policy: &PersistentPolicy,
    secret: &SecretRef,
) -> Option<(SlackUser, Result<Secret, String>)> {
    let spec = policy.definitions().secret(&secret.owner, &secret.name)?;
    let SecretKind::SlackUser(user) = &spec.kind else {
        return None;
    };
    let value = crate::secrets::read_source(secret, &spec.source).map_err(|e| e.to_string());
    Some((user.clone(), value))
}

/// A sign-in `owner` keeps of the same person through the same app, without token rotation,
/// as `user` is: it holds the same user token, which Slack gives a person once for an app.
pub(crate) fn shared_with(
    policy: &PersistentPolicy,
    owner: &Principal,
    user: &SlackUser,
) -> Option<SecretRef> {
    if user.rotating {
        return None;
    }
    policy
        .definitions()
        .secrets
        .get(owner)?
        .iter()
        .find(|(_, spec)| {
            matches!(&spec.kind, SecretKind::SlackUser(other)
                if !other.rotating
                    && other.client_id == user.client_id
                    && other.user_id == user.user_id
                    && other.team_id == user.team_id
                    && other.enterprise_id == user.enterprise_id)
        })
        .map(|(name, _)| SecretRef::new(owner.clone(), name.clone()))
}

/// The client secret of `app`, the secret `app_ref`, while `app_ref` is still that app: one
/// stored over it with another client never gets a code meant for this one.
fn app_secret(
    policy: &SharedPolicy,
    app_ref: &SecretRef,
    app: &SlackOauthApp,
) -> Result<Secret, String> {
    let source = app_source(&read(policy), app_ref, app)
        .ok_or_else(|| format!("{app_ref} is gone, or is another app now"))?;
    crate::secrets::read_source(app_ref, &source).map_err(|e| e.to_string())
}

/// Where the client secret of `app` is kept, while `app_ref` is still that app.
fn app_source(
    policy: &PersistentPolicy,
    app_ref: &SecretRef,
    app: &SlackOauthApp,
) -> Option<SecretSource> {
    policy
        .definitions()
        .secret(&app_ref.owner, &app_ref.name)
        .and_then(|spec| match &spec.kind {
            SecretKind::SlackOauthApp(now) if now == app => Some(spec.source.clone()),
            _ => None,
        })
}

/// The kind of the secret already at `secret` when it is no Slack sign-in, which a sign-in
/// would destroy; a sign-in replaces only a sign-in.
pub fn other_secret_at(policy: &PersistentPolicy, secret: &SecretRef) -> Option<&'static str> {
    policy
        .definitions()
        .secret(&secret.owner, &secret.name)
        .map(|spec| &spec.kind)
        .filter(|kind| !matches!(kind, SecretKind::SlackUser(_)))
        .map(SecretKind::name)
}

/// Why a sign-in is not stored at `secret`, which holds a `kind` already.
pub fn taken(secret: &SecretRef, kind: &str) -> String {
    format!(
        "{secret} is a {kind} already; sign in under another name (--name), or remove it first (mondenkind user secret rm {})",
        secret.name
    )
}

/// The user scopes a sign-in through `app` asks for: `requested`, each one of the app's, or
/// all the app's when none is. Refused before anyone is sent to Slack.
pub fn scopes_to_ask(app: &SlackOauthApp, requested: &[String]) -> Result<Vec<String>, String> {
    if requested.is_empty() {
        return Ok(app.scopes.clone());
    }
    let mut scopes: Vec<String> = Vec::new();
    for scope in requested.iter().map(|s| s.trim()) {
        if !app.scopes.iter().any(|allowed| allowed == scope) {
            return Err(format!(
                "scope {scope:?} is not among the app's scopes ({}); a sign-in asks for no more than the app's definition lists",
                app.scopes.join(", ")
            ));
        }
        if !scopes.iter().any(|known| known == scope) {
            scopes.push(scope.to_owned());
        }
    }
    Ok(scopes)
}

/// Forgets sign-ins finished long enough ago, and those that waited too long for a code.
fn prune(logins: &mut HashMap<String, Login>, now: Timestamp) {
    logins.retain(|_, login| match login.finished_at {
        Some(at) => now.duration_since(at) < KEEP_FINISHED,
        None => login.view.state != api::SlackLoginState::Waiting || now < login.view.expires_at,
    });
}

#[cfg(test)]
pub(crate) mod tests {
    use mondenkind_store::Definitions;

    use super::*;
    use crate::slack::tests::{
        Answer, CLIENT_ID, CLIENT_SECRET, Fake, REDIRECT, alice, app, app_ref, fake_slack,
        stored_value, test_slack, with_app,
    };

    async fn logins(signed_in: Option<bool>) -> (Arc<Logins>, Arc<Fake>, SharedPolicy) {
        crate::secrets::test_vault();
        let (fake, base) = fake_slack().await;
        let policy = with_app(Definitions::default(), signed_in);
        let slack = Arc::new(test_slack(base));
        (Arc::new(Logins::new(policy.clone(), slack)), fake, policy)
    }

    /// Starts alice signing in as `name`, asking for `scopes`; for all the app's, when none.
    fn start(logins: &Logins, name: &str, scopes: &[&str]) -> api::SlackLogin {
        let requested: Vec<String> = scopes.iter().map(|s| (*s).to_owned()).collect();
        logins
            .start(
                alice(),
                app_ref(),
                app(),
                SecretName::new(name).unwrap(),
                scopes_to_ask(&app(), &requested).unwrap(),
            )
            .unwrap()
    }

    /// The query of the authorization URL.
    pub(crate) fn query(login: &api::SlackLogin) -> HashMap<String, String> {
        let (base, query) = login.authorization_url.split_once('?').unwrap();
        assert_eq!(base, AUTHORIZATION_URL);
        form_urlencoded::parse(query.as_bytes())
            .into_owned()
            .collect()
    }

    /// Has the fake Slack send the person back with a code for `login`; the code and the
    /// state it came with.
    pub(crate) fn consent(fake: &Fake, login: &api::SlackLogin) -> (String, String) {
        let query = query(login);
        (fake.code_for(&query["user_scope"]), query["state"].clone())
    }

    async fn hand_over(
        logins: &Arc<Logins>,
        fake: &Fake,
        login: &api::SlackLogin,
    ) -> api::SlackLogin {
        let (code, state) = consent(fake, login);
        logins
            .code(&login.id, &alice(), code, &state)
            .await
            .unwrap()
    }

    fn stored(policy: &SharedPolicy, secret: &str) -> Option<(SlackUser, String)> {
        let policy = read(policy);
        let secret: SecretRef = secret.parse().unwrap();
        let spec = crate::secrets::spec(&policy, &secret).ok()?;
        let SecretKind::SlackUser(user) = &spec.kind else {
            panic!("{:?}", spec.kind);
        };
        Some((user.clone(), spec.description.clone()))
    }

    #[tokio::test]
    async fn a_sign_in_is_stored_as_the_persons_user_token() {
        let (logins, fake, policy) = logins(None).await;
        let started = start(&logins, "slack", &["search:read", "users:read"]);
        assert_eq!(started.state, api::SlackLoginState::Waiting);
        assert_eq!(started.secret, "user:alice/slack");
        assert_eq!(started.redirect_uri, REDIRECT);
        let query = query(&started);
        assert_eq!(query["client_id"], CLIENT_ID);
        assert_eq!(query["redirect_uri"], REDIRECT);
        assert_eq!(query["user_scope"], "search:read,users:read");
        assert_eq!(query["state"].len(), 43);
        // No bot scope, and nothing of the client secret.
        assert!(!query.contains_key("scope"));
        assert!(!query.contains_key("client_secret"));
        assert!(!query.contains_key("team"));
        // Only who started it sees it.
        assert_eq!(logins.view(&started.id, &UserId::new("bob").unwrap()), None);

        *fake.left_out.lock().unwrap() = vec!["users:read".to_owned()];
        let (code, state) = consent(&fake, &started);
        assert!(matches!(
            logins
                .code(&started.id, &alice(), code.clone(), "forged")
                .await,
            Err(CodeError::State)
        ));
        assert!(fake.calls.lock().unwrap().is_empty());
        let done = logins
            .code(&started.id, &alice(), code.clone(), &state)
            .await
            .unwrap();
        assert_eq!(done.state, api::SlackLoginState::Done, "{done:?}");
        assert_eq!(done.account.as_deref(), Some("U0123ABCDE on Acme"));
        assert_eq!(done.scopes, ["search:read"]);
        assert_eq!(done.missing, ["users:read"]);
        assert!(!done.rotating);
        assert_eq!(logins.view(&started.id, &alice()), Some(done.clone()));
        let shown = serde_json::to_string(&done).unwrap();
        assert!(!shown.contains("xoxp-"), "{shown}");
        // One code a sign-in.
        assert!(matches!(
            logins.code(&started.id, &alice(), code, &state).await,
            Err(CodeError::NotWaiting)
        ));
        // Traded with the client secret and the same redirect_uri.
        let calls = fake.calls_of("authorization_code");
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0]["client_secret"], CLIENT_SECRET);
        assert_eq!(calls[0]["redirect_uri"], REDIRECT);

        let (user, description) = stored(&policy, "user:alice/slack").unwrap();
        assert_eq!(user.app, app_ref());
        assert_eq!(user.user_id, "U0123ABCDE");
        assert_eq!(user.team_id.as_deref(), Some("T0123ABCDE"));
        assert_eq!(user.scopes, ["search:read"]);
        assert!(!user.rotating);
        assert_eq!(description, "U0123ABCDE on Acme");
        let secret: SecretRef = "user:alice/slack".parse().unwrap();
        assert_eq!(stored_value(&policy, &secret), "xoxp-slack-code-1");
        let token = logins
            .slack()
            .user_token(&policy, &secret, &user)
            .await
            .unwrap();
        assert_eq!(token.expose(), "xoxp-slack-code-1");
        // Nothing revoked on the way.
        assert!(fake.revoked.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_rotating_sign_in_keeps_the_refresh_token_and_serves_its_user_token_first() {
        let (logins, fake, policy) = logins(None).await;
        *fake.answer.lock().unwrap() = Answer::Rotating;
        let done = hand_over(&logins, &fake, &start(&logins, "slack", &[])).await;
        assert_eq!(done.state, api::SlackLoginState::Done, "{done:?}");
        assert!(done.rotating);
        let secret: SecretRef = "user:alice/slack".parse().unwrap();
        let (user, _) = stored(&policy, "user:alice/slack").unwrap();
        assert!(user.rotating);
        assert_eq!(stored_value(&policy, &secret), "xoxe-1-slack-code-1");
        let token = logins
            .slack()
            .user_token(&policy, &secret, &user)
            .await
            .unwrap();
        assert_eq!(token.expose(), "xoxe.xoxp-slack-code-1");
        assert!(fake.calls_of("refresh_token").is_empty());
    }

    #[tokio::test]
    async fn a_sign_in_elsewhere_than_the_apps_team_is_not_kept_and_its_token_revoked() {
        let (logins, fake, policy) = logins(None).await;
        let app = SlackOauthApp {
            team: Some("T0123ABCDE".into()),
            ..app()
        };
        crate::slack::tests::store(
            &policy,
            &app_ref(),
            SecretKind::SlackOauthApp(app.clone()),
            CLIENT_SECRET,
        );
        let start = |logins: &Logins| {
            logins
                .start(
                    alice(),
                    app_ref(),
                    app.clone(),
                    SecretName::new("slack").unwrap(),
                    app.scopes.clone(),
                )
                .unwrap()
        };
        let started = start(&logins);
        assert_eq!(query(&started)["team"], "T0123ABCDE");
        *fake.answer.lock().unwrap() = Answer::OtherTeam;
        let failed = hand_over(&logins, &fake, &started).await;
        assert_eq!(failed.state, api::SlackLoginState::Failed);
        assert_eq!(
            failed.reason.as_deref(),
            Some(
                "the sign-in is to Other, and the app's sign-ins are to T0123ABCDE alone; sign in again, to that one"
            )
        );
        assert!(stored(&policy, "user:alice/slack").is_none());
        assert_eq!(*fake.revoked.lock().unwrap(), ["xoxp-slack-code-1"]);
        // In the workspace, it is kept.
        *fake.answer.lock().unwrap() = Answer::Grant;
        let done = hand_over(&logins, &fake, &start(&logins)).await;
        assert_eq!(done.state, api::SlackLoginState::Done, "{done:?}");
    }

    #[tokio::test]
    async fn what_slack_refuses_or_leaves_out_is_said_and_nothing_stored() {
        let (logins, fake, policy) = logins(None).await;
        *fake.answer.lock().unwrap() = Answer::Refuse;
        let failed = hand_over(&logins, &fake, &start(&logins, "slack", &[])).await;
        assert_eq!(failed.state, api::SlackLoginState::Failed);
        assert_eq!(
            failed.reason.as_deref(),
            Some("the code could not be traded for a token: Slack said invalid_code")
        );
        *fake.answer.lock().unwrap() = Answer::NoUserToken;
        let failed = hand_over(&logins, &fake, &start(&logins, "slack", &[])).await;
        assert_eq!(
            failed.reason.as_deref(),
            Some(
                "the code could not be traded for a token: Slack's answer could not be read: it holds no user token"
            )
        );
        assert!(stored(&policy, "user:alice/slack").is_none());
        // An organization-wide install names the organization.
        *fake.answer.lock().unwrap() = Answer::Organization;
        let done = hand_over(&logins, &fake, &start(&logins, "slack", &[])).await;
        assert_eq!(done.account.as_deref(), Some("U0123ABCDE on E0123ABCDE"));
    }

    #[tokio::test]
    async fn a_name_taken_meanwhile_keeps_its_secret_and_the_token_is_revoked() {
        let (logins, fake, policy) = logins(None).await;
        let started = start(&logins, "notes", &[]);
        let taking = policy.clone();
        *fake.during_exchange.lock().unwrap() = Some(Box::new(move || {
            crate::slack::tests::store(
                &taking,
                &"user:alice/notes".parse().unwrap(),
                SecretKind::Opaque,
                "mine",
            );
        }));
        let failed = hand_over(&logins, &fake, &started).await;
        assert_eq!(failed.state, api::SlackLoginState::Failed);
        assert!(
            failed
                .reason
                .as_deref()
                .unwrap()
                .starts_with("user:alice/notes is a opaque already"),
            "{failed:?}"
        );
        assert_eq!(
            stored_value(&policy, &"user:alice/notes".parse().unwrap()),
            "mine"
        );
        assert_eq!(*fake.revoked.lock().unwrap(), ["xoxp-slack-code-1"]);
    }

    #[tokio::test]
    async fn ending_a_sign_in_revokes_its_token_unless_another_sign_in_holds_it() {
        let (logins, fake, policy) = logins(Some(false)).await;
        let secret = crate::slack::tests::secret();
        let user = crate::slack::tests::user(false);
        // A second sign-in of alice's through the app holds the same token; the one ended is
        // forgotten first.
        crate::slack::tests::store(
            &policy,
            &"user:alice/slack-too".parse().unwrap(),
            SecretKind::SlackUser(user.clone()),
            "xoxp-0",
        );
        write(&policy)
            .delete_owned_secret(&secret.owner, &secret.name, &alice(), Timestamp::now())
            .unwrap();
        let shared = shared_with(&read(&policy), &secret.owner, &user);
        assert_eq!(shared, Some("user:alice/slack-too".parse().unwrap()));
        let end = logins
            .end(
                &secret,
                &user,
                Ok(Secret::new("xoxp-0".into())),
                None,
                shared,
            )
            .await;
        assert_eq!(end.state, api::SignInEndState::Alive);
        assert!(
            end.reason
                .unwrap()
                .starts_with("user:alice/slack-too holds the same user token")
        );
        assert!(fake.revoked.lock().unwrap().is_empty());
        // Alone, it is revoked.
        let end = logins
            .end(&secret, &user, Ok(Secret::new("xoxp-0".into())), None, None)
            .await;
        assert_eq!(end.state, api::SignInEndState::Ended);
        assert_eq!(end.service, api::SignInService::Slack);
        assert_eq!(*fake.revoked.lock().unwrap(), ["xoxp-0"]);
        // Slack refusing to revoke leaves it alive, and says so.
        *fake.refuse_revoke.lock().unwrap() = Some("ratelimited".into());
        let end = logins
            .end(&secret, &user, Ok(Secret::new("xoxp-1".into())), None, None)
            .await;
        assert_eq!(end.state, api::SignInEndState::Alive);
        assert!(end.reason.unwrap().contains("Slack said ratelimited"));
        // A rotating one: the refresh token goes with the secret, the kept token is revoked.
        *fake.refuse_revoke.lock().unwrap() = None;
        let rotating = crate::slack::tests::user(true);
        let end = logins
            .end(
                &secret,
                &rotating,
                Ok(Secret::new("xoxe-1-0".into())),
                Some(Secret::new("xoxe.xoxp-kept".into())),
                None,
            )
            .await;
        assert_eq!(end.state, api::SignInEndState::Lapsing);
        assert!(
            end.reason
                .unwrap()
                .contains("the user token ProxyBox kept is revoked")
        );
        assert_eq!(
            fake.revoked.lock().unwrap().last().unwrap(),
            "xoxe.xoxp-kept"
        );
        assert!(!fake.revoked.lock().unwrap().iter().any(|t| t == "xoxe-1-0"));
    }

    #[test]
    fn a_sign_in_asks_for_no_more_than_the_apps_scopes() {
        let app = app();
        assert_eq!(
            scopes_to_ask(&app, &[]).unwrap(),
            ["search:read", "users:read", "chat:write"]
        );
        assert_eq!(
            scopes_to_ask(&app, &["users:read".into(), " users:read".into()]).unwrap(),
            ["users:read"]
        );
        let refused = scopes_to_ask(&app, &["admin".into()]).unwrap_err();
        assert!(refused.contains("not among the app's scopes"), "{refused}");
    }
}
