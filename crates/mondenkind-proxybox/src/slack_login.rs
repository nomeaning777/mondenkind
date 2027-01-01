//! People signing in to Slack through a `slack-oauth-app`: Slack's OAuth v2 for user scopes
//! alone, Slack sending the browser back to the app's `redirect_uri`, an `https://` one, from
//! which the person pastes the address.
//!
//! ProxyBox starts the sign-in and keeps its `state`; the CLI opens the authorization URL and
//! hands back the code Slack redirects with; ProxyBox trades it for the person's user token
//! with the client secret, and stores it as their `slack-user` secret: the user token, or the
//! refresh token where the app has token rotation on. Neither passes through the CLI.
//!
//! A sign-in removed or replaced is ended on Slack: its user token is revoked, unless another
//! secret of the person's holds that very token, as when Slack gave it again to a sign-in
//! through the same app. Revoking a token of an app without token rotation usually ends the
//! person's authorization of the app, and every token of it. So ending one tells of another
//! sign-in kept of the same authorization, which may go with it; and a sign-in replaced by
//! one of its own authorization is not ended, which would end the one replacing it. A sign-in
//! not kept has its token revoked on the same terms, and tells of the same.
//!
//! A sign-in has no more scopes than its app lists: Slack's user token keeps every scope the
//! person allowed the app before, so one Slack gives with more is not kept.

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
    /// The scopes given and not asked for, among the app's: allowed before.
    extra: Vec<String>,
    /// The sign-in stored under the name before, and how ending it went.
    replaced: Option<api::SignInEnd>,
}

/// A Slack sign-in removed or replaced, as it was, to be ended on Slack once the policy's lock
/// is let go: read before it went, and what else of the person's its token goes with, read
/// once it is gone.
pub(crate) struct Ending {
    secret: SecretRef,
    user: SlackUser,
    /// Its stored value: the user token, or with token rotation the refresh token.
    value: Result<Secret, String>,
    /// With token rotation: the user token ProxyBox kept of it.
    kept: Option<Secret>,
    with: With,
}

/// What else of the person's a token to revoke goes with.
#[derive(Clone, Debug, PartialEq, Eq)]
enum With {
    Nothing,
    /// Another sign-in holds the token itself: revoking it would end that one, and ending that
    /// one revokes it.
    Held(SecretRef),
    /// Another secret, no sign-in but a value stored by hand, holds the token itself: revoking
    /// it would end that one, and removing that one revokes nothing.
    HeldByHand(SecretRef),
    /// The sign-in replacing it, without token rotation as this one, is of the same
    /// authorization, with a token of its own, which revoking this one usually ends too.
    Replacing(SecretRef),
    /// The sign-in replacing it, with token rotation, is of the same authorization: its
    /// tokens are not this one's, which is revoked, and whether that ends the authorization
    /// it is of too is not known.
    ReplacingRotating(SecretRef),
    /// Another sign-in kept is of the same authorization, with a token of its own, which
    /// revoking this one may end too.
    Authorization(SecretRef),
}

/// Why a sign-in is ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Why {
    /// The person removed it.
    Removed,
    /// Something else was stored under its name.
    Replaced,
}

/// How a person ends a token of theirs that ProxyBox does not revoke.
const END_ON_SLACK: &str = "to end the token, remove the app from the person's account on Slack";
/// What is said of the token of a sign-in not kept that Slack did not revoke.
const UNREVOKED: &str = "the token Slack gave could not be revoked, and may still work until the app is removed from the person's account on Slack";

/// What became of the token of a sign-in not kept.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Discarded {
    /// Revoked; with another sign-in kept of the same authorization, which may go with it.
    Revoked(Option<SecretRef>),
    /// Not revoked: the sign-in named holds that very token.
    Spared(SecretRef),
    /// Not revoked: the secret named, a value stored by hand, holds that very token.
    SparedByHand(SecretRef),
    /// Slack did not revoke it.
    Failed,
}

impl Discarded {
    /// What `reason`, why the sign-in is not kept, says besides of this.
    fn told(&self, reason: String) -> String {
        match self {
            Discarded::Revoked(Some(other)) => format!(
                "{reason}; the token Slack gave is revoked, which usually ends the person's authorization of the app, which {other} is of too: should that one stop working, sign in again"
            ),
            Discarded::Failed => format!("{reason}; {UNREVOKED}"),
            Discarded::Revoked(None) | Discarded::Spared(_) | Discarded::SparedByHand(_) => reason,
        }
    }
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
            extra: Vec::new(),
            rotating: false,
            reason: None,
            replaced: None,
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
            Ok(Done {
                user,
                missing,
                extra,
                replaced,
            }) => {
                info!(%secret, account = user.who(), rotating = user.rotating, "Slack sign-in stored");
                login.view.state = api::SlackLoginState::Done;
                login.view.account = Some(user.who());
                login.view.rotating = user.rotating;
                login.view.scopes = user.scopes;
                login.view.missing = missing;
                login.view.extra = extra;
                login.view.replaced = replaced;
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
        // The app's scopes are the most a sign-in has, whatever Slack kept from before: one
        // Slack does not say the scopes of cannot be held to them.
        if user.scopes.is_empty() {
            let discarded = self.discard(secret, &user, &exchanged.access_token).await;
            return Err(discarded.told(
                "Slack did not say which scopes the token has, so it cannot be held to the app's: the sign-in is not kept".to_owned(),
            ));
        }
        let beyond: Vec<String> = user
            .scopes
            .iter()
            .filter(|scope| !app.scopes.contains(scope))
            .cloned()
            .collect();
        if !beyond.is_empty() {
            let discarded = self.discard(secret, &user, &exchanged.access_token).await;
            return Err(beyond_the_app(&beyond, app, user.rotating, &discarded));
        }
        match self.keep(pending, secret, &user, &exchanged, asked_at) {
            Ok(replaced) => {
                let replaced = match replaced {
                    Some(ending) => self.end(ending, Why::Replaced).await,
                    None => None,
                };
                Ok(Done {
                    missing: crate::slack::missing(&pending.asked, exchanged.scope.as_deref()),
                    extra: user
                        .scopes
                        .iter()
                        .filter(|scope| !pending.asked.contains(scope))
                        .cloned()
                        .collect(),
                    replaced,
                    user,
                })
            }
            Err(reason) => {
                let discarded = self.discard(secret, &user, &exchanged.access_token).await;
                Err(discarded.told(reason))
            }
        }
    }

    /// Stores the sign-in `user` as `secret`, once it is found to be one to keep; the sign-in
    /// it replaced, to be ended.
    fn keep(
        &self,
        pending: &Pending,
        secret: &SecretRef,
        user: &SlackUser,
        exchanged: &Exchanged,
        asked_at: Timestamp,
    ) -> Result<Option<Ending>, String> {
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
        let before = sign_in_at(&policy, secret);
        policy
            .put_owned_secret(owned)
            .map_err(|e| format!("the sign-in could not be stored: {e}"))?;
        // The user token kept of the sign-in replaced goes, before this one's is kept in its
        // place; what else holds the replaced one's is read once this one is kept.
        let kept = before
            .as_ref()
            .and_then(|(_, _, nonce)| self.slack.forget(secret, nonce));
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
        let replaced =
            before.map(|before| ending(&policy, &self.slack, secret, before, kept, true));
        drop(policy);
        Ok(replaced)
    }

    /// Revokes `token`, which Slack gave for the sign-in `user` that is not kept, unless a
    /// secret of the person's holds that very token. Another sign-in kept of the same
    /// authorization does not spare it, nothing having replaced it: it may go with it, as
    /// when a sign-in is removed, and is told of.
    async fn discard(&self, secret: &SecretRef, user: &SlackUser, token: &Secret) -> Discarded {
        let with = with(
            &read(&self.policy),
            &self.slack,
            &secret.owner,
            None,
            user,
            Some(token),
        );
        let same = match with {
            With::Held(other) => {
                info!(%secret, %other, "the user token of a sign-in not kept is not revoked: another sign-in holds it");
                return Discarded::Spared(other);
            }
            With::HeldByHand(other) => {
                info!(%secret, %other, "the user token of a sign-in not kept is not revoked: another secret holds it");
                return Discarded::SparedByHand(other);
            }
            With::Authorization(other)
            | With::Replacing(other)
            | With::ReplacingRotating(other) => Some(other),
            With::Nothing => None,
        };
        match self.slack.revoke(token).await {
            Ok(true) => {
                info!(%secret, "the user token of a sign-in not kept is revoked");
                Discarded::Revoked(same)
            }
            Ok(false) => {
                warn!(%secret, "Slack did not revoke the user token of a sign-in not kept");
                Discarded::Failed
            }
            Err(error) => {
                warn!(%secret, %error, "the user token of a sign-in not kept could not be revoked");
                Discarded::Failed
            }
        }
    }

    /// Ends on Slack the sign-in `ending` is of, removed or replaced (`why`): revokes its user
    /// token, unless another secret of the person's holds it. With token rotation the stored
    /// value is the refresh token, which never left ProxyBox and is gone with the secret, and
    /// the user token ProxyBox kept is revoked; one Slack made before it lapses on its own.
    /// Without, revoking usually ends the person's authorization of the app: another sign-in of
    /// it goes too, which a sign-in removed tells of, and for which a sign-in replaced is not
    /// ended. Nothing, when the sign-in replacing it holds its very token.
    pub(crate) async fn end(&self, ending: Ending, why: Why) -> Option<api::SignInEnd> {
        let Ending {
            secret,
            user,
            value,
            kept,
            with,
        } = ending;
        let ended = |state, reason: Option<String>| {
            Some(api::SignInEnd {
                state,
                reason,
                service: api::SignInService::Slack,
            })
        };
        if let With::Held(other) | With::HeldByHand(other) = &with {
            if why == Why::Replaced && *other == secret {
                info!(%secret, "Slack sign-in replaced by one holding the same user token");
                return None;
            }
            info!(%secret, %other, "Slack sign-in forgotten; its user token is another secret's too, and is not revoked");
            // Ending a sign-in revokes its token; removing a value stored by hand, nothing.
            let how = if matches!(with, With::HeldByHand(_)) {
                format!(": it is no sign-in, and removing it revokes nothing; {END_ON_SLACK}")
            } else {
                "; remove it too to end the token".to_owned()
            };
            return ended(
                api::SignInEndState::Alive,
                Some(format!(
                    "{other} holds the same user token, and still serves{how}"
                )),
            );
        }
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
        // Replaced by a sign-in of its own authorization: revoking it would end that one.
        if let With::Replacing(other) = &with {
            info!(%secret, %other, "Slack sign-in replaced; its user token is not revoked, which would end the sign-in replacing it");
            return ended(
                api::SignInEndState::Alive,
                Some(
                    "its user token is not revoked: that usually ends the person's authorization of the app, and the sign-in replacing it is of it too; it goes when that one is ended"
                        .to_owned(),
                ),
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
                let reason = match &with {
                    With::Authorization(other) => Some(format!(
                        "revoking it usually ends the person's authorization of the app, which {other} is of too: should that one stop working, sign in again"
                    )),
                    With::ReplacingRotating(_) => Some(
                        "the sign-in replacing it, with token rotation, is of the same authorization of the app, which revoking it may have ended: should the new one stop working, sign in again"
                            .to_owned(),
                    ),
                    _ => None,
                };
                ended(api::SignInEndState::Ended, reason)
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

/// The sign-in at `secret`, if it is a Slack sign-in, with its value and the nonce it was
/// stored with; read before it is removed or replaced, to end it with.
pub(crate) fn sign_in_at(
    policy: &PersistentPolicy,
    secret: &SecretRef,
) -> Option<(SlackUser, Result<Secret, String>, Vec<u8>)> {
    let spec = policy.definitions().secret(&secret.owner, &secret.name)?;
    let SecretKind::SlackUser(user) = &spec.kind else {
        return None;
    };
    let SecretSource::Stored { nonce, .. } = &spec.source else {
        return None;
    };
    let value = crate::secrets::read_source(secret, &spec.source).map_err(|e| e.to_string());
    Some((user.clone(), value, nonce.clone()))
}

/// The sign-in `before` was at `secret`, once it is gone from there: removed, or `replaced`
/// by what is there now; `kept`, the user token ProxyBox kept of it, forgotten with it. Read
/// under the lock that took it away, so that what else holds its token is read as it is then.
pub(crate) fn ending(
    policy: &PersistentPolicy,
    slack: &Slack,
    secret: &SecretRef,
    before: (SlackUser, Result<Secret, String>, Vec<u8>),
    kept: Option<Secret>,
    replaced: bool,
) -> Ending {
    let (user, value, _) = before;
    // The token that would be revoked.
    let token = if user.rotating {
        kept.as_ref()
    } else {
        value.as_ref().ok()
    };
    let replacing = replaced.then_some(secret);
    let with = with(policy, slack, &secret.owner, replacing, &user, token);
    Ending {
        secret: secret.clone(),
        user,
        value,
        kept,
        with,
    }
}

/// What else of `owner`'s revoking `token`, of the sign-in `user`, would end: a secret that
/// holds the token itself, stored or kept; else, without token rotation, a sign-in of the same
/// authorization (the same person, through the same app, in the same place): `replacing`,
/// what replaced it, before any other.
fn with(
    policy: &PersistentPolicy,
    slack: &Slack,
    owner: &Principal,
    replacing: Option<&SecretRef>,
    user: &SlackUser,
    token: Option<&Secret>,
) -> With {
    if let Some(token) = token
        && let Some(held) = holding(policy, owner, replacing, token)
            .or_else(|| slack.keeping(owner, token).map(With::Held))
    {
        return held;
    }
    if user.rotating {
        return With::Nothing;
    }
    // Of the same authorization: whether it rotates, when it is.
    let of_it = |secret: &SecretRef| {
        policy
            .definitions()
            .secret(&secret.owner, &secret.name)
            .and_then(|spec| match &spec.kind {
                SecretKind::SlackUser(other)
                    if other.client_id == user.client_id
                        && other.user_id == user.user_id
                        && other.team_id == user.team_id
                        && other.enterprise_id == user.enterprise_id =>
                {
                    Some(other.rotating)
                }
                _ => None,
            })
    };
    // One with token rotation replacing it does not spare it: ending that one later revokes
    // only the user token it keeps, never this one's, which would be left working.
    if let Some(replacing) = replacing
        && let Some(rotating) = of_it(replacing)
    {
        return if rotating {
            With::ReplacingRotating(replacing.clone())
        } else {
            With::Replacing(replacing.clone())
        };
    }
    policy
        .definitions()
        .secrets
        .get(owner)
        .into_iter()
        .flatten()
        .map(|(name, _)| SecretRef::new(owner.clone(), name.clone()))
        .find(|other| Some(other) != replacing && of_it(other).is_some())
        .map_or(With::Nothing, With::Authorization)
}

/// A secret `owner` stored whose value is `token`: a sign-in ([`With::Held`]), or a value
/// stored by hand ([`With::HeldByHand`]). `replacing`, what replaced the sign-in, before any
/// other; then a value stored by hand, which ending every sign-in leaves working.
fn holding(
    policy: &PersistentPolicy,
    owner: &Principal,
    replacing: Option<&SecretRef>,
    token: &Secret,
) -> Option<With> {
    policy
        .definitions()
        .secrets
        .get(owner)?
        .iter()
        .filter(|(_, spec)| matches!(spec.source, SecretSource::Stored { .. }))
        .filter_map(|(name, spec)| {
            let secret = SecretRef::new(owner.clone(), name.clone());
            if !crate::secrets::read_source(&secret, &spec.source)
                .is_ok_and(|value| value == *token)
            {
                return None;
            }
            let first = Some(&secret) == replacing;
            let held = match spec.kind {
                SecretKind::SlackUser(_) => With::Held(secret),
                _ => With::HeldByHand(secret),
            };
            Some((!first, matches!(held, With::Held(_)), held))
        })
        .min_by_key(|(later, sign_in, _)| (*later, *sign_in))
        .map(|(_, _, held)| held)
}

/// Why a sign-in Slack gave `beyond`, scopes the app does not list, is not kept, and what to
/// do; `rotating`, whether the app has token rotation on; `discarded`, what became of its
/// token. Without token rotation, revoking the token usually ends the authorization, and the
/// scopes allowed before with it; with it, revoking ends that token alone, and the
/// authorization is to be ended on Slack.
fn beyond_the_app(
    beyond: &[String],
    app: &SlackOauthApp,
    rotating: bool,
    discarded: &Discarded,
) -> String {
    const ON_SLACK: &str = "remove the app from the person's account on Slack, which ends every token of theirs the app has, and sign in again";
    let unrevoked = if *discarded == Discarded::Failed {
        "; the token Slack gave could not be revoked, and may still work until then"
    } else {
        ""
    };
    let how = match discarded {
        _ if rotating => format!(
            "{ON_SLACK}: with token rotation, revoking the token Slack gave ends that token alone, and the authorization keeps the scopes allowed before{unrevoked}"
        ),
        Discarded::Revoked(None) => "sign in again: the token Slack gave is revoked now, which usually ends the authorization, and the scopes allowed before with it".to_owned(),
        Discarded::Revoked(Some(other)) => format!(
            "sign in again: the token Slack gave is revoked now, which usually ends the authorization, and the scopes allowed before with it; {other} is of it too, and may stop working"
        ),
        Discarded::Spared(other) => format!(
            "remove {other}, which holds the token Slack gave (mondenkind user secret rm {}), and sign in again",
            other.name
        ),
        // Ending a sign-in revokes its token; removing a value stored by hand, nothing.
        Discarded::SparedByHand(other) => format!(
            "{ON_SLACK}: {other} holds the token Slack gave, and is no sign-in, so removing it revokes nothing"
        ),
        Discarded::Failed => format!("{ON_SLACK}{unrevoked}"),
    };
    format!(
        "Slack gave the sign-in {} besides, beyond the app's scopes ({}): Slack's user token keeps every scope the person allowed the app before, and a sign-in has no more than the app lists. Add {} to the app's scopes, or {how}",
        beyond.join(", "),
        app.scopes.join(", "),
        if beyond.len() == 1 { "it" } else { "them" },
    )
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
    async fn a_revocation_slack_refuses_says_nothing_of_the_token() {
        use axum::{Router, routing::post};
        let router = Router::new().route(
            "/api/auth.revoke",
            post(|headers: axum::http::HeaderMap| async move {
                (
                    axum::http::StatusCode::BAD_GATEWAY,
                    headers["authorization"].to_str().unwrap().to_string(),
                )
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let slack = Arc::new(test_slack(format!(
            "http://{}",
            listener.local_addr().unwrap()
        )));
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let logins = Arc::new(Logins::new(with_app(Definitions::default(), None), slack));
        let result = logins
            .end(alone(false, "xoxp-removed", None), Why::Removed)
            .await
            .unwrap();
        assert_eq!(result.state, api::SignInEndState::Alive);
        assert!(
            !serde_json::to_string(&result)
                .unwrap()
                .contains("xoxp-removed"),
            "user token in SignInEnd"
        );
    }

    #[tokio::test]
    async fn signing_in_to_another_workspace_under_the_name_revokes_the_token_replaced() {
        let (logins, fake, policy) = logins(None).await;
        let first = hand_over(&logins, &fake, &start(&logins, "slack", &[])).await;
        let before = stored_value(&policy, &crate::slack::tests::secret());
        *fake.answer.lock().unwrap() = Answer::OtherTeam;
        let second = hand_over(&logins, &fake, &start(&logins, "slack", &[])).await;
        assert_eq!(second.state, api::SlackLoginState::Done);
        assert_ne!(first.account, second.account);
        assert!(
            fake.revoked.lock().unwrap().contains(&before),
            "previous workspace token never revoked"
        );
    }

    #[tokio::test]
    async fn invalid_auth_from_auth_revoke_leaves_the_sign_in_alive() {
        let (logins, fake, _) = logins(None).await;
        *fake.refuse_revoke.lock().unwrap() = Some("invalid_auth".to_string());
        let end = logins
            .end(alone(false, "test", None), Why::Removed)
            .await
            .unwrap();
        assert_eq!(end.state, api::SignInEndState::Alive);
        assert!(end.reason.unwrap().contains("Slack said invalid_auth"));
    }

    #[tokio::test]
    async fn a_failed_exchange_says_nothing_of_the_client_secret() {
        use axum::{Router, routing::post};
        crate::secrets::test_vault();
        let (fake, _) = fake_slack().await;
        let router = Router::new().route(
            "/api/oauth.v2.access",
            post(|body: String| async move { (axum::http::StatusCode::BAD_GATEWAY, body) }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let slack = Arc::new(test_slack(format!(
            "http://{}",
            listener.local_addr().unwrap()
        )));
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let logins = Arc::new(Logins::new(with_app(Definitions::default(), None), slack));
        let result = hand_over(&logins, &fake, &start(&logins, "slack", &[])).await;
        assert_eq!(result.state, api::SlackLoginState::Failed);
        assert!(
            !serde_json::to_string(&result)
                .unwrap()
                .contains(CLIENT_SECRET),
            "client secret in failed SlackLogin response"
        );
    }

    #[tokio::test]
    async fn a_sign_in_with_scopes_beyond_the_apps_is_not_stored() {
        let (logins, fake, policy) = logins(None).await;
        let login = start(&logins, "slack", &["search:read"]);
        // Simulate an earlier authorization with a scope no longer in the app definition.
        assert!(!app().scopes.iter().any(|s| s == "files:write"));
        let code = fake.code_for("search:read,files:write");
        let result = logins
            .code(&login.id, &alice(), code, &query(&login)["state"])
            .await
            .unwrap();
        assert!(
            result.state != api::SlackLoginState::Done
                && stored(&policy, "user:alice/slack").is_none(),
            "stored scopes exceed the app definition"
        );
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

    /// The sign-in `user:alice/slack`, rotating or not, of `value`, with `kept`, removed with
    /// nothing else of alice's holding its token.
    fn alone(rotating: bool, value: &str, kept: Option<&str>) -> Ending {
        Ending {
            secret: crate::slack::tests::secret(),
            user: crate::slack::tests::user(rotating),
            value: Ok(Secret::new(value.to_owned())),
            kept: kept.map(|kept| Secret::new(kept.to_owned())),
            with: With::Nothing,
        }
    }

    /// Removes `user:alice/slack` as the user API does: what else holds its token is read once
    /// it is gone.
    fn remove(policy: &SharedPolicy, slack: &Slack) -> Ending {
        let secret = crate::slack::tests::secret();
        let mut policy = write(policy);
        let before = sign_in_at(&policy, &secret).unwrap();
        policy
            .delete_owned_secret(&secret.owner, &secret.name, &alice(), Timestamp::now())
            .unwrap();
        let kept = slack.forget(&secret, &before.2);
        ending(&policy, slack, &secret, before, kept, false)
    }

    #[tokio::test]
    async fn ending_a_sign_in_revokes_its_token_unless_another_secret_holds_that_very_token() {
        let (logins, fake, policy) = logins(Some(false)).await;
        // Another secret of alice's holds the same token: it is not revoked.
        crate::slack::tests::store(
            &policy,
            &"user:alice/slack-too".parse().unwrap(),
            SecretKind::SlackUser(crate::slack::tests::user(false)),
            "xoxp-0",
        );
        let ending = remove(&policy, logins.slack());
        assert_eq!(
            ending.with,
            With::Held("user:alice/slack-too".parse().unwrap())
        );
        let end = logins.end(ending, Why::Removed).await.unwrap();
        assert_eq!(end.state, api::SignInEndState::Alive);
        assert!(
            end.reason
                .unwrap()
                .starts_with("user:alice/slack-too holds the same user token")
        );
        assert!(fake.revoked.lock().unwrap().is_empty());
        // Alone, it is revoked.
        let end = logins
            .end(alone(false, "xoxp-0", None), Why::Removed)
            .await
            .unwrap();
        assert_eq!(end.state, api::SignInEndState::Ended);
        assert_eq!(end.reason, None);
        assert_eq!(end.service, api::SignInService::Slack);
        assert_eq!(*fake.revoked.lock().unwrap(), ["xoxp-0"]);
        // Slack refusing to revoke leaves it alive, and says so.
        *fake.refuse_revoke.lock().unwrap() = Some("ratelimited".into());
        let end = logins
            .end(alone(false, "xoxp-1", None), Why::Removed)
            .await
            .unwrap();
        assert_eq!(end.state, api::SignInEndState::Alive);
        assert!(end.reason.unwrap().contains("Slack said ratelimited"));
        // Or with an error Slack does not document: it is not repeated.
        *fake.refuse_revoke.lock().unwrap() = Some("xoxp-1 is the token".into());
        let end = logins
            .end(alone(false, "xoxp-1", None), Why::Removed)
            .await
            .unwrap();
        assert_eq!(end.state, api::SignInEndState::Alive);
        assert!(!end.reason.unwrap().contains("xoxp-1"));
        // A rotating one: the refresh token goes with the secret, the kept token is revoked.
        *fake.refuse_revoke.lock().unwrap() = None;
        let end = logins
            .end(
                alone(true, "xoxe-1-0", Some("xoxe.xoxp-kept")),
                Why::Removed,
            )
            .await
            .unwrap();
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

    #[tokio::test]
    async fn removing_a_sign_in_whose_token_a_value_stored_by_hand_holds_says_to_end_it_on_slack() {
        let (logins, fake, policy) = logins(Some(false)).await;
        // A sign-in holds the token, and a value stored by hand: removing the one revokes it,
        // the other nothing, and it is the one said.
        crate::slack::tests::store(
            &policy,
            &"user:alice/slack-too".parse().unwrap(),
            SecretKind::SlackUser(crate::slack::tests::user(false)),
            "xoxp-0",
        );
        crate::slack::tests::store(
            &policy,
            &"user:alice/token".parse().unwrap(),
            SecretKind::Opaque,
            "xoxp-0",
        );
        let end = logins
            .end(remove(&policy, logins.slack()), Why::Removed)
            .await
            .unwrap();
        assert_eq!(end.state, api::SignInEndState::Alive);
        assert_eq!(
            end.reason.as_deref(),
            Some(
                "user:alice/token holds the same user token, and still serves: it is no sign-in, and removing it revokes nothing; to end the token, remove the app from the person's account on Slack"
            )
        );
        assert!(fake.revoked.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_sign_in_beyond_the_apps_scopes_whose_token_a_value_stored_by_hand_holds_says_to_end_it_on_slack()
     {
        let (logins, fake, policy) = logins(None).await;
        *fake.same_token.lock().unwrap() = Some("xoxp-same".into());
        let beyond = |logins: Arc<Logins>, fake: Arc<Fake>| async move {
            let login = start(&logins, "slack", &["search:read"]);
            let code = fake.code_for("search:read,files:write");
            let failed = logins
                .code(&login.id, &alice(), code, &query(&login)["state"])
                .await
                .unwrap();
            assert_eq!(failed.state, api::SlackLoginState::Failed);
            failed.reason.unwrap()
        };
        // Held by a sign-in, which removing revokes it.
        crate::slack::tests::store(
            &policy,
            &"user:alice/slack-too".parse().unwrap(),
            SecretKind::SlackUser(crate::slack::tests::user(false)),
            "xoxp-same",
        );
        let reason = beyond(logins.clone(), fake.clone()).await;
        assert!(
            reason.ends_with(
                "Add it to the app's scopes, or remove user:alice/slack-too, which holds the token Slack gave (mondenkind user secret rm slack-too), and sign in again"
            ),
            "{reason}"
        );
        // Held by a value stored by hand too, which removing revokes nothing.
        crate::slack::tests::store(
            &policy,
            &"user:alice/token".parse().unwrap(),
            SecretKind::Opaque,
            "xoxp-same",
        );
        let reason = beyond(logins.clone(), fake.clone()).await;
        assert!(
            reason.ends_with(
                "Add it to the app's scopes, or remove the app from the person's account on Slack, which ends every token of theirs the app has, and sign in again: user:alice/token holds the token Slack gave, and is no sign-in, so removing it revokes nothing"
            ),
            "{reason}"
        );
        assert!(fake.revoked.lock().unwrap().is_empty());
        assert!(stored(&policy, "user:alice/slack").is_none());
    }

    #[tokio::test]
    async fn a_sign_in_of_the_same_authorization_with_another_token_is_told_of_when_one_is_removed()
    {
        let (logins, fake, policy) = logins(Some(false)).await;
        crate::slack::tests::store(
            &policy,
            &"user:alice/slack-old".parse().unwrap(),
            SecretKind::SlackUser(crate::slack::tests::user(false)),
            "xoxp-old",
        );
        let ending = remove(&policy, logins.slack());
        assert_eq!(
            ending.with,
            With::Authorization("user:alice/slack-old".parse().unwrap())
        );
        // Removed, it is revoked all the same; the other may go with it.
        let end = logins.end(ending, Why::Removed).await.unwrap();
        assert_eq!(end.state, api::SignInEndState::Ended);
        assert!(
            end.reason
                .unwrap()
                .contains("which user:alice/slack-old is of too"),
        );
        assert_eq!(*fake.revoked.lock().unwrap(), ["xoxp-0"]);
    }

    #[tokio::test]
    async fn signing_in_again_ends_the_sign_in_replaced_unless_that_ends_the_new_one() {
        let (logins, fake, policy) = logins(None).await;
        let secret = crate::slack::tests::secret();
        let first = hand_over(&logins, &fake, &start(&logins, "slack", &[])).await;
        assert_eq!(first.replaced, None);
        // Slack gives the same token again: nothing to end.
        let same = stored_value(&policy, &secret);
        let again = start(&logins, "slack", &[]);
        let (code, state) = consent(&fake, &again);
        *fake.same_token.lock().unwrap() = Some(same.clone());
        let done = logins
            .code(&again.id, &alice(), code, &state)
            .await
            .unwrap();
        assert_eq!(done.state, api::SlackLoginState::Done, "{done:?}");
        assert_eq!(done.replaced, None);
        assert!(fake.revoked.lock().unwrap().is_empty());
        // Another token of the same authorization: revoking the old one would end the new
        // one, so it is not.
        *fake.same_token.lock().unwrap() = None;
        let done = hand_over(&logins, &fake, &start(&logins, "slack", &[])).await;
        let replaced = done.replaced.unwrap();
        assert_eq!(replaced.state, api::SignInEndState::Alive);
        assert!(
            replaced
                .reason
                .unwrap()
                .contains("the sign-in replacing it is of it too")
        );
        assert!(fake.revoked.lock().unwrap().is_empty());
        // Of another workspace: ended.
        let before = stored_value(&policy, &secret);
        *fake.answer.lock().unwrap() = Answer::OtherTeam;
        let done = hand_over(&logins, &fake, &start(&logins, "slack", &[])).await;
        assert_eq!(done.replaced.unwrap().state, api::SignInEndState::Ended);
        assert_eq!(*fake.revoked.lock().unwrap(), [before]);
    }

    #[tokio::test]
    async fn signing_in_again_elsewhere_ends_the_sign_in_replaced_though_another_of_its_authorization_is_kept()
     {
        let (logins, fake, policy) = logins(Some(false)).await;
        // Of the replaced one's authorization, not of the one replacing it.
        crate::slack::tests::store(
            &policy,
            &"user:alice/slack-old".parse().unwrap(),
            SecretKind::SlackUser(crate::slack::tests::user(false)),
            "xoxp-old",
        );
        *fake.answer.lock().unwrap() = Answer::OtherTeam;
        let done = hand_over(&logins, &fake, &start(&logins, "slack", &[])).await;
        assert_eq!(done.state, api::SlackLoginState::Done, "{done:?}");
        let replaced = done.replaced.unwrap();
        assert_eq!(replaced.state, api::SignInEndState::Ended);
        assert!(
            replaced
                .reason
                .unwrap()
                .contains("which user:alice/slack-old is of too")
        );
        assert_eq!(*fake.revoked.lock().unwrap(), ["xoxp-0"]);
    }

    #[tokio::test]
    async fn a_sign_in_not_kept_has_its_token_revoked_though_another_of_its_authorization_is_kept()
    {
        let (logins, fake, policy) = logins(Some(false)).await;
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
        // user:alice/slack is of the same authorization, with a token of its own.
        assert_eq!(*fake.revoked.lock().unwrap(), ["xoxp-slack-code-1"]);
        let reason = failed.reason.unwrap();
        assert!(
            reason.starts_with("user:alice/notes is a opaque already"),
            "{reason}"
        );
        assert!(
            reason.contains("which user:alice/slack is of too"),
            "{reason}"
        );
    }

    #[tokio::test]
    async fn a_sign_in_not_kept_whose_token_slack_did_not_revoke_says_it_may_still_work() {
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
        let started = logins
            .start(
                alice(),
                app_ref(),
                app.clone(),
                SecretName::new("slack").unwrap(),
                app.scopes.clone(),
            )
            .unwrap();
        *fake.answer.lock().unwrap() = Answer::OtherTeam;
        *fake.refuse_revoke.lock().unwrap() = Some("ratelimited".into());
        let failed = hand_over(&logins, &fake, &started).await;
        assert_eq!(failed.state, api::SlackLoginState::Failed);
        assert_eq!(
            failed.reason.as_deref(),
            Some(
                "the sign-in is to Other, and the app's sign-ins are to T0123ABCDE alone; sign in again, to that one; the token Slack gave could not be revoked, and may still work until the app is removed from the person's account on Slack"
            )
        );
        // Beyond the app's scopes, the same is said.
        *fake.answer.lock().unwrap() = Answer::Grant;
        let login = logins
            .start(
                alice(),
                app_ref(),
                app.clone(),
                SecretName::new("slack").unwrap(),
                vec!["search:read".into()],
            )
            .unwrap();
        let code = fake.code_for("search:read,files:write");
        let failed = logins
            .code(&login.id, &alice(), code, &query(&login)["state"])
            .await
            .unwrap();
        let reason = failed.reason.unwrap();
        assert!(
            reason.ends_with(
                "remove the app from the person's account on Slack, which ends every token of theirs the app has, and sign in again; the token Slack gave could not be revoked, and may still work until then"
            ),
            "{reason}"
        );
        assert!(fake.revoked.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_sign_in_without_token_rotation_replaced_by_one_with_it_is_revoked() {
        // As when the app gets token rotation on, and everyone signs in again.
        let (logins, fake, _policy) = logins(Some(false)).await;
        *fake.answer.lock().unwrap() = Answer::Rotating;
        let done = hand_over(&logins, &fake, &start(&logins, "slack", &[])).await;
        assert_eq!(done.state, api::SlackLoginState::Done, "{done:?}");
        assert!(done.rotating);
        let replaced = done.replaced.unwrap();
        assert_eq!(replaced.state, api::SignInEndState::Ended);
        assert!(
            replaced
                .reason
                .unwrap()
                .ends_with("should the new one stop working, sign in again")
        );
        assert_eq!(*fake.revoked.lock().unwrap(), ["xoxp-0"]);
    }

    #[tokio::test]
    async fn a_sign_in_slack_does_not_say_the_scopes_of_is_not_kept_and_its_token_revoked() {
        let (logins, fake, policy) = logins(None).await;
        *fake.answer.lock().unwrap() = Answer::NoScope;
        let failed = hand_over(&logins, &fake, &start(&logins, "slack", &[])).await;
        assert_eq!(failed.state, api::SlackLoginState::Failed);
        assert_eq!(
            failed.reason.as_deref(),
            Some(
                "Slack did not say which scopes the token has, so it cannot be held to the app's: the sign-in is not kept"
            )
        );
        assert!(stored(&policy, "user:alice/slack").is_none());
        assert_eq!(*fake.revoked.lock().unwrap(), ["xoxp-slack-code-1"]);
    }

    #[tokio::test]
    async fn with_token_rotation_a_sign_in_beyond_the_apps_scopes_says_to_remove_the_app_on_slack()
    {
        let (logins, fake, policy) = logins(None).await;
        *fake.answer.lock().unwrap() = Answer::Rotating;
        let login = start(&logins, "slack", &["search:read"]);
        let code = fake.code_for("search:read,files:write");
        let failed = logins
            .code(&login.id, &alice(), code, &query(&login)["state"])
            .await
            .unwrap();
        assert_eq!(failed.state, api::SlackLoginState::Failed);
        let reason = failed.reason.unwrap();
        assert!(
            reason.ends_with(
                "Add it to the app's scopes, or remove the app from the person's account on Slack, which ends every token of theirs the app has, and sign in again: with token rotation, revoking the token Slack gave ends that token alone, and the authorization keeps the scopes allowed before"
            ),
            "{reason}"
        );
        assert!(stored(&policy, "user:alice/slack").is_none());
    }

    #[tokio::test]
    async fn signing_in_again_with_rotation_revokes_the_user_token_kept_of_the_one_replaced() {
        let (logins, fake, policy) = logins(None).await;
        *fake.answer.lock().unwrap() = Answer::Rotating;
        let first = hand_over(&logins, &fake, &start(&logins, "slack", &[])).await;
        assert!(first.rotating);
        let done = hand_over(&logins, &fake, &start(&logins, "slack", &[])).await;
        let replaced = done.replaced.unwrap();
        assert_eq!(replaced.state, api::SignInEndState::Lapsing);
        assert_eq!(*fake.revoked.lock().unwrap(), ["xoxe.xoxp-slack-code-1"]);
        // The new one's is kept, and serves.
        let secret = crate::slack::tests::secret();
        let (user, _) = stored(&policy, "user:alice/slack").unwrap();
        let token = logins
            .slack()
            .user_token(&policy, &secret, &user)
            .await
            .unwrap();
        assert_eq!(token.expose(), "xoxe.xoxp-slack-code-2");
    }

    #[tokio::test]
    async fn a_sign_in_with_scopes_beyond_the_apps_says_which_and_how_to_sign_in() {
        let (logins, fake, policy) = logins(None).await;
        let login = start(&logins, "slack", &["search:read"]);
        let code = fake.code_for("search:read,files:write");
        let failed = logins
            .code(&login.id, &alice(), code, &query(&login)["state"])
            .await
            .unwrap();
        assert_eq!(failed.state, api::SlackLoginState::Failed);
        let reason = failed.reason.unwrap();
        assert!(
            reason.starts_with(
                "Slack gave the sign-in files:write besides, beyond the app's scopes (search:read, users:read, chat:write)"
            ),
            "{reason}"
        );
        assert!(
            reason.contains("Add it to the app's scopes, or sign in again"),
            "{reason}"
        );
        assert_eq!(*fake.revoked.lock().unwrap(), ["xoxp-slack-code-1"]);
        assert!(stored(&policy, "user:alice/slack").is_none());
        // Within the app's, more than asked for is kept, and said.
        let login = start(&logins, "slack", &["search:read"]);
        let code = fake.code_for("search:read,users:read");
        let done = logins
            .code(&login.id, &alice(), code, &query(&login)["state"])
            .await
            .unwrap();
        assert_eq!(done.state, api::SlackLoginState::Done, "{done:?}");
        assert_eq!(done.scopes, ["search:read", "users:read"]);
        assert_eq!(done.extra, ["users:read"]);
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
