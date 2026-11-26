//! People signing in to Google through a `google-oauth-client`. Google's device flow cannot
//! ask for Gmail's or Calendar's scopes, so the sign-in is the authorization code flow with
//! PKCE, the redirect taken on loopback by the person's CLI.
//!
//! ProxyBox starts the sign-in and keeps its `state` and PKCE verifier; the CLI opens the
//! authorization URL and hands back the code Google redirects with; ProxyBox trades it for
//! tokens with the client secret and stores the refresh token as the person's `google-user`
//! secret. The refresh token never passes through the CLI.
//!
//! Google keeps one grant for a Google account and a Cloud project together, whichever of the
//! project's clients signed in, and revoking any token of it ends all of it: every token of
//! every client of the project. So one sign-in at most is kept for each: a second one under
//! another name is refused, and what it got is dropped, neither stored nor revoked.
//!
//! A sign-in forgotten or replaced is ended on Google: its refresh token is revoked, alone
//! with its project (see `Logins::projects`), so that no sign-in of the same grant is stored
//! meanwhile only to be ended with it. One replaced by a sign-in through a client of the same
//! project is ended when that one starts, the grant being theirs together, and forgotten
//! however that went; one of another grant once the new one is stored, unless a sign-in of
//! its grant is kept by then.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, MutexGuard};

// The fake Google of the tests below makes PKCE challenges and ID tokens of its own.
#[cfg(test)]
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jiff::{SignedDuration, Timestamp};
use mondenkind_api as api;
use mondenkind_core::{LoopbackRedirect, Principal, SecretName, SecretRef, UserId};
use mondenkind_store::google::{GoogleOauthClient, GoogleUser, project_of};
use mondenkind_store::{OwnedSecret, SecretKind, SecretSource, SecretSpec};
use serde::Deserialize;
use tracing::{info, warn};

use crate::google::{AUTHORIZATION_URL, Google};
use crate::oauth::{Audience, Pkce, id_token_claims, random_token};
use crate::secrets::Secret;
use crate::state::{PersistentPolicy, SharedPolicy, read, write};

/// The name a sign-in is stored under when none is given.
pub const DEFAULT_NAME: &str = "google";
/// Sign-ins one person may have waiting at once.
const MAX_WAITING: usize = 3;
/// How long a sign-in waits for its code. Google says nothing of it (the code flow has no
/// `expires_in`), and the person is at the browser meanwhile.
const WAIT_FOR_CODE: SignedDuration = SignedDuration::from_mins(10);
/// How long a finished sign-in can still be looked at.
const KEEP_FINISHED: SignedDuration = SignedDuration::from_mins(10);
/// The longest a sign-in waits its turn with its client's project (see `Logins::projects`)
/// before it trades its code: past it, the code is not traded. A token already given that is
/// to be revoked waits as long as it takes: what holds the project is bounded by Google's own
/// timeouts.
const WAIT_FOR_CLIENT: std::time::Duration = std::time::Duration::from_secs(60);
/// What Google's own scopes are written under; a scope is named by what follows.
pub const SCOPE_PREFIX: &str = "https://www.googleapis.com/auth/";
/// Where a person ends what Google could not: the apps with access to their account.
pub const PERMISSIONS_PAGE: &str = "https://myaccount.google.com/permissions";
/// What every sign-in asks for besides, to know who signed in.
const IDENTITY_SCOPES: [&str; 2] = ["openid", "email"];
/// Who issues Google's ID tokens, as their `iss` says.
const ISSUERS: [&str; 2] = ["https://accounts.google.com", "accounts.google.com"];

/// The sign-ins under way and just finished.
pub struct Logins {
    policy: SharedPolicy,
    google: Arc<Google>,
    logins: Mutex<HashMap<String, Login>>,
    /// By Cloud project (of the client ID): held shared by each sign-in from trading its code
    /// until what came of it is stored or dropped, and alone while a token of the project is
    /// revoked. Revoking ends a grant, and so must never fall between another sign-in of it
    /// getting its tokens and being stored: who signed in is known only once the tokens are
    /// there.
    projects: Mutex<HashMap<String, Arc<tokio::sync::RwLock<()>>>>,
    /// How long a sign-in waits its turn with its client's project.
    wait_for_client: std::time::Duration,
    /// Told when a sign-in is about to wait to be alone with a project, to revoke.
    #[cfg(test)]
    pub(crate) before_revoking: Arc<tokio::sync::Notify>,
}

impl std::fmt::Debug for Logins {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Logins").finish_non_exhaustive()
    }
}

struct Login {
    by: UserId,
    view: api::GoogleLogin,
    finished_at: Option<Timestamp>,
    /// What the code is traded with; taken out with the one code a sign-in accepts.
    pending: Option<Pending>,
}

/// What a sign-in waiting for its code keeps for trading it.
struct Pending {
    client_ref: SecretRef,
    client: GoogleOauthClient,
    state: String,
    verifier: Secret,
    /// The scopes asked for, written out.
    asked: Vec<String>,
}

/// Why a sign-in could not start.
#[derive(Debug, thiserror::Error)]
pub enum LoginError {
    #[error("{by} has {MAX_WAITING} sign-ins waiting already; finish or let one expire")]
    TooMany { by: UserId },
    #[error(
        "other sign-ins of the client's project kept it busy too long to end the sign-in before; sign in again"
    )]
    Busy,
}

/// Why a code is not taken.
#[derive(Debug, thiserror::Error)]
pub enum CodeError {
    #[error("{by} started no sign-in {id}, or it finished long ago")]
    Unknown { by: UserId, id: String },
    #[error("the sign-in took its code already, or stopped waiting for it; sign in again")]
    NotWaiting,
    #[error("the state is not the sign-in's: this answer from Google is not for it")]
    State,
}

/// What a sign-in that went through gives the person to know.
struct Done {
    user: GoogleUser,
    /// The scopes asked for and not allowed, short.
    missing: Vec<String>,
    /// How ending the sign-in it replaced went, one through another client.
    replaced: Option<api::SignInEnd>,
}

impl Logins {
    pub fn new(policy: SharedPolicy, google: Arc<Google>) -> Self {
        Self {
            policy,
            google,
            logins: Mutex::new(HashMap::new()),
            projects: Mutex::new(HashMap::new()),
            wait_for_client: WAIT_FOR_CLIENT,
            #[cfg(test)]
            before_revoking: Arc::new(tokio::sync::Notify::new()),
        }
    }

    /// Waits at most `wait` for a turn with a client; for tests.
    #[cfg(test)]
    fn waiting_at_most(mut self, wait: std::time::Duration) -> Self {
        self.wait_for_client = wait;
        self
    }

    /// The lock of the project of the client `client_id`: see `projects`.
    pub(crate) fn project_lock(&self, client_id: &str) -> Arc<tokio::sync::RwLock<()>> {
        self.projects
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(project_of(client_id).to_owned())
            .or_default()
            .clone()
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, Login>> {
        self.logins.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Starts `by` signing in through `client` (the secret `client_ref`), asking for
    /// `scopes` (from [`scopes_to_ask`]), Google to send them back to `redirect_uri` (checked
    /// by [`check_redirect_uri`]), and the sign-in to be stored as their secret `name`.
    /// Checking that they may use the client is the caller's.
    ///
    /// A sign-in stored under the name through the same client is ended first, and said so:
    /// should this one go no further, there is none.
    pub async fn start(
        &self,
        by: UserId,
        client_ref: SecretRef,
        client: GoogleOauthClient,
        name: SecretName,
        scopes: Vec<String>,
        redirect_uri: String,
    ) -> Result<api::GoogleLogin, LoginError> {
        self.room_for(&by)?;
        let secret = SecretRef::new(Principal::User(by.clone()), name);
        let replaced = self.end_before(&by, &secret, &client).await?;
        let now = Timestamp::now();
        let mut logins = self.lock();
        prune(&mut logins, now);
        let id = uuid::Uuid::new_v4().simple().to_string();
        let state = random_token();
        let Pkce {
            verifier,
            challenge,
        } = Pkce::new();
        let authorization_url = format!(
            "{AUTHORIZATION_URL}?{}",
            form_urlencoded::Serializer::new(String::new())
                .extend_pairs([
                    ("client_id", client.client_id.as_str()),
                    ("redirect_uri", &redirect_uri),
                    ("response_type", "code"),
                    ("scope", &scopes.join(" ")),
                    ("state", &state),
                    ("code_challenge", &challenge),
                    ("code_challenge_method", "S256"),
                    ("access_type", "offline"),
                    ("prompt", "consent"),
                ])
                .finish()
        );
        let view = api::GoogleLogin {
            id: id.clone(),
            state: api::GoogleLoginState::Waiting,
            authorization_url,
            redirect_uri,
            expires_at: now + WAIT_FOR_CODE,
            secret: secret.to_string(),
            account: None,
            scopes: Vec::new(),
            missing: Vec::new(),
            reason: None,
            replaced,
            replaced_when_stored: false,
        };
        info!(%by, client = %client_ref, %secret, sign_in = %id, scopes = scopes.join(" "), "Google sign-in started");
        logins.insert(
            id,
            Login {
                by,
                view: view.clone(),
                finished_at: None,
                pending: Some(Pending {
                    client_ref,
                    client,
                    state,
                    verifier,
                    asked: scopes,
                }),
            },
        );
        Ok(view)
    }

    /// Whether `by` may have one more sign-in waiting.
    fn room_for(&self, by: &UserId) -> Result<(), LoginError> {
        let mut logins = self.lock();
        prune(&mut logins, Timestamp::now());
        let waiting = logins
            .values()
            .filter(|l| l.by == *by && l.view.state == api::GoogleLoginState::Waiting)
            .count();
        if waiting >= MAX_WAITING {
            return Err(LoginError::TooMany { by: by.clone() });
        }
        Ok(())
    }

    /// Ends the sign-in stored at `secret` when it is through a client of `client`'s project,
    /// alone with the project, and forgets it however that went: what a new sign-in of the
    /// project starts with, ending it later being ending the new one too. How it went, if
    /// there was one.
    async fn end_before(
        &self,
        by: &UserId,
        secret: &SecretRef,
        client: &GoogleOauthClient,
    ) -> Result<Option<api::SignInEnd>, LoginError> {
        let through_client = |policy: &PersistentPolicy| {
            sign_in_at(policy, secret)
                .filter(|(user, _, _)| user.project() == project_of(&client.client_id))
        };
        if through_client(&read(&self.policy)).is_none() {
            return Ok(None);
        }
        let _alone = tokio::time::timeout(
            self.wait_for_client,
            self.project_lock(&client.client_id).write_owned(),
        )
        .await
        .map_err(|_| LoginError::Busy)?;
        // As it is now that this is alone with the project.
        let Some((user, nonce, refresh)) = through_client(&read(&self.policy)) else {
            return Ok(None);
        };
        let end = self.end(secret, refresh).await;
        // Forgotten whatever Google said, if it is still the one ended: one Google did not
        // end is the person's to end by hand, which the answer says.
        let mut policy = write(&self.policy);
        if sign_in_at(&policy, secret)
            .is_some_and(|(now, now_nonce, _)| now == user && now_nonce == nonce)
            && let Err(error) =
                policy.delete_owned_secret(&secret.owner, &secret.name, by, Timestamp::now())
        {
            warn!(%secret, %error, "the sign-in before could not be forgotten");
        }
        drop(policy);
        info!(%secret, state = ?end.state, "the sign-in before, of the same project, ended for a new one");
        Ok(Some(end))
    }

    /// Ends on Google the sign-in at `secret` whose refresh token is `refresh`, and forgets
    /// the access token kept for it. Revoking any token of it ends the whole grant of its
    /// account and project: the caller is alone with the project. A token Google no longer
    /// takes is ended already.
    pub(crate) async fn end(
        &self,
        secret: &SecretRef,
        refresh: Result<Secret, String>,
    ) -> api::SignInEnd {
        self.google.forget(secret);
        let revoked = match refresh {
            Ok(refresh) => self
                .google
                .revoke(&refresh)
                .await
                .map_err(|e| e.to_string()),
            Err(error) => Err(error),
        };
        match revoked {
            Ok(()) => {
                info!(%secret, "sign-in ended on Google");
                api::SignInEnd {
                    state: api::SignInEndState::Ended,
                    reason: None,
                    service: api::SignInService::Google,
                }
            }
            Err(reason) => {
                warn!(%secret, %reason, "sign-in not ended on Google");
                api::SignInEnd {
                    state: api::SignInEndState::Alive,
                    reason: Some(format!("{reason}; end it at {PERMISSIONS_PAGE}")),
                    service: api::SignInService::Google,
                }
            }
        }
    }

    /// Waits to be alone with the project of the client `client_id`, for ending a sign-in of
    /// it; as long as it takes, the sign-ins under way each ending within Google's timeouts.
    pub(crate) async fn alone_with(
        &self,
        client_id: &str,
    ) -> tokio::sync::OwnedRwLockWriteGuard<()> {
        #[cfg(test)]
        self.before_revoking.notify_one();
        self.project_lock(client_id).write_owned().await
    }

    /// The sign-in `id`, if `by` started it.
    pub fn view(&self, id: &str, by: &UserId) -> Option<api::GoogleLogin> {
        let mut logins = self.lock();
        prune(&mut logins, Timestamp::now());
        logins
            .get(id)
            .filter(|login| login.by == *by)
            .map(|login| login.view.clone())
    }

    /// Takes the code Google sent `by` back with, for their sign-in `id`, if `state` is the
    /// sign-in's and it is still waiting; a sign-in takes one code, and stops waiting with
    /// it. Trades the code for tokens and stores the sign-in, which goes on to the end
    /// should the caller go away meanwhile; says what came of it.
    pub async fn code(
        self: &Arc<Self>,
        id: &str,
        by: &UserId,
        code: String,
        state: &str,
    ) -> Result<api::GoogleLogin, CodeError> {
        let (pending, secret, redirect_uri) = {
            let mut logins = self.lock();
            prune(&mut logins, Timestamp::now());
            let login = logins
                .get_mut(id)
                .filter(|login| login.by == *by)
                .ok_or_else(|| CodeError::Unknown {
                    by: by.clone(),
                    id: id.to_owned(),
                })?;
            if login.view.state != api::GoogleLoginState::Waiting {
                return Err(CodeError::NotWaiting);
            }
            let pending = login.pending.as_ref().expect("a waiting sign-in keeps it");
            if pending.state != state {
                warn!(%by, sign_in = %id, "a Google sign-in was handed a state that is not its own");
                return Err(CodeError::State);
            }
            login.view.state = api::GoogleLoginState::Exchanging;
            let secret: SecretRef = login.view.secret.parse().expect("written from a ref");
            (
                login.pending.take().expect("checked above"),
                secret,
                login.view.redirect_uri.clone(),
            )
        };
        let this = self.clone();
        let id = id.to_owned();
        let finishing = tokio::spawn(async move {
            let outcome = this.finish(&pending, &secret, &redirect_uri, &code).await;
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
    ) -> api::GoogleLogin {
        let mut logins = self.lock();
        let Some(login) = logins.get_mut(id) else {
            unreachable!("a sign-in being finished is not pruned");
        };
        login.finished_at = Some(Timestamp::now());
        match outcome {
            Ok(Done {
                user,
                missing,
                replaced,
            }) => {
                info!(%secret, account = user.who(), "Google sign-in stored");
                login.view.state = api::GoogleLoginState::Done;
                login.view.account = Some(user.who().to_owned());
                login.view.scopes = user.scopes;
                login.view.missing = missing;
                if replaced.is_some() {
                    login.view.replaced = replaced;
                    login.view.replaced_when_stored = true;
                }
            }
            Err(reason) => {
                info!(%secret, %reason, "Google sign-in failed");
                login.view.state = api::GoogleLoginState::Failed;
                login.view.reason = Some(reason);
            }
        }
        login.view.clone()
    }

    /// Trades `code` for tokens and stores the sign-in as `secret`.
    async fn finish(
        &self,
        pending: &Pending,
        secret: &SecretRef,
        redirect_uri: &str,
        code: &str,
    ) -> Result<Done, String> {
        let client = &pending.client;
        let client_lock = self.project_lock(&client.client_id);
        let trading = tokio::time::timeout(self.wait_for_client, client_lock.clone().read_owned())
            .await
            .map_err(|_| {
                "other sign-ins of the client's project kept it busy too long; sign in again"
                    .to_owned()
            })?;
        // The client as it is now that it is this one's turn.
        let client_secret = client_secret(&self.policy, &pending.client_ref, client)
            .map_err(|reason| format!("{reason}; sign in again"))?;
        let tokens = self
            .google
            .exchange_code(
                client,
                &client_secret,
                code,
                &pending.verifier,
                redirect_uri,
            )
            .await
            .map_err(|error| format!("the code could not be traded for tokens: {error}"))?;
        // Who signed in, from the ID token the token endpoint gave over TLS: no signature
        // to check, only that it is Google's and for this client.
        let identity = tokens
            .id_token
            .as_deref()
            .ok_or_else(|| "Google's answer holds no ID token".to_owned())
            .and_then(|token| identity(token, &client.client_id))
            .map_err(|reason| format!("Google did not say who signed in: {reason}"))?;
        let Some(refresh) = tokens.refresh_token else {
            // Revoking ends the grant, and with it a sign-in of this person through this
            // client kept already: with one kept, there is nothing to do. Else alone with the
            // client: every other sign-in through it has stored what it got, or waits to
            // trade its code until this is done; what is kept is looked at again then.
            drop(trading);
            let kept = |logins: &Self| {
                !with_grant(
                    &read(&logins.policy),
                    &identity.sub,
                    project_of(&client.client_id),
                )
                .is_empty()
            };
            if !kept(self) {
                #[cfg(test)]
                self.before_revoking.notify_one();
                // As long as it takes: the sign-ins under way each end within Google's
                // timeouts, and a token Google gave is not left behind unrevoked.
                let _alone = client_lock.write().await;
                if !kept(self)
                    && let Err(error) = self.google.revoke(&tokens.access_token).await
                {
                    warn!(%secret, %error, "an access token was not revoked; it lapses within the hour");
                }
            }
            return Err(
                "Google gave no refresh token, and ProxyBox keeps only sign-ins it can renew; sign in again"
                    .to_owned(),
            );
        };
        let granted = granted(tokens.scope.as_deref(), &pending.asked);
        let missing = missing(&pending.asked, tokens.scope.as_deref());
        let Some(vault) = crate::secrets::vault() else {
            return Err(
                "ProxyBox keeps no owners' secrets ([secrets] key_file is not configured)"
                    .to_owned(),
            );
        };
        let Principal::User(by) = &secret.owner else {
            unreachable!("a sign-in is stored for the person");
        };
        let user = GoogleUser {
            client: pending.client_ref.clone(),
            client_id: client.client_id.clone(),
            sub: identity.sub,
            email: identity.email,
            scopes: granted,
        };
        let (nonce, sealed) = vault.seal(secret, refresh.expose());
        let owned = OwnedSecret {
            owner: secret.owner.clone(),
            name: secret.name.clone(),
            spec: SecretSpec {
                kind: SecretKind::GoogleUser(user.clone()),
                source: SecretSource::Stored {
                    nonce: nonce.clone(),
                    sealed,
                },
                description: description(&user),
                readable: false,
            },
            updated_at: Timestamp::now(),
            updated_by: by.clone(),
        };
        let before = {
            let mut policy = write(&self.policy);
            // The client may have gone, or become another, while Google was asked: a sign-in
            // through it would serve nothing.
            if client_source(&policy, &pending.client_ref, client).is_none() {
                return Err(format!(
                    "{} is gone, or is another client now; sign in again",
                    pending.client_ref
                ));
            }
            // Checked when the sign-in started, and again now that it is stored: another
            // secret may have taken the name meanwhile.
            if let Some(kind) = other_secret_at(&policy, secret) {
                return Err(taken(secret, kind));
            }
            // What Google gave is dropped: revoking it would end the sign-in kept already.
            if let Some(kept) = with_grant(&policy, &user.sub, user.project())
                .into_iter()
                .find(|kept| kept != secret)
            {
                let kept = if kept.owner == secret.owner {
                    kept.to_string()
                } else {
                    "another person's secret".to_owned()
                };
                return Err(format!(
                    "{} is signed in through a client of this project already, as {kept}; Google keeps one sign-in for the two, so use that one, or remove it first (mondenkind user secret rm)",
                    user.who()
                ));
            }
            // A sign-in replaced here, stored since this one started (another account, or
            // another project), is of another grant: ended below. One of this grant is not:
            // ending it would end this one.
            let before =
                sign_in_at(&policy, secret).filter(|(before, _, _)| !before.same_grant(&user));
            policy
                .put_owned_secret(owned)
                .map_err(|e| format!("the sign-in could not be stored: {e}"))?;
            before
        };
        // The access token the sign-in came with serves first.
        self.google
            .seed(secret, &user, nonce, tokens.access_token, tokens.expires_in);
        // Its grant is another: ended once this one is stored, alone with its project, and
        // holding this one's no longer; unless a sign-in of its grant is kept by then, which
        // ending it would end.
        drop(trading);
        let replaced = match before {
            Some((before, _, refresh)) => {
                let _alone = self.alone_with(&before.client_id).await;
                if with_grant(&read(&self.policy), &before.sub, before.project()).is_empty() {
                    Some(self.end(secret, refresh).await)
                } else {
                    info!(%secret, "the sign-in replaced is not ended: one of its grant is kept now");
                    None
                }
            }
            None => None,
        };
        Ok(Done {
            user,
            missing,
            replaced,
        })
    }
}

/// The client secret of `client`, the secret `client_ref`, while `client_ref` is still that
/// client: one stored over it with another client ID never gets a code meant for this one.
fn client_secret(
    policy: &SharedPolicy,
    client_ref: &SecretRef,
    client: &GoogleOauthClient,
) -> Result<Secret, String> {
    let source = client_source(&read(policy), client_ref, client)
        .ok_or_else(|| format!("{client_ref} is gone, or is another client now"))?;
    crate::secrets::read_source(client_ref, &source).map_err(|e| e.to_string())
}

/// Where the secret of `client` is kept, while `client_ref` is still that client.
fn client_source(
    policy: &PersistentPolicy,
    client_ref: &SecretRef,
    client: &GoogleOauthClient,
) -> Option<SecretSource> {
    policy
        .definitions()
        .secret(&client_ref.owner, &client_ref.name)
        .and_then(|spec| match &spec.kind {
            SecretKind::GoogleOauthClient(now) if now == client => Some(spec.source.clone()),
            _ => None,
        })
}

/// The sign-ins kept, anyone's, of the Google account `sub` through a client of `project`.
pub(crate) fn with_grant(policy: &PersistentPolicy, sub: &str, project: &str) -> Vec<SecretRef> {
    policy
        .definitions()
        .secrets
        .iter()
        .flat_map(|(owner, secrets)| {
            secrets
                .iter()
                .filter_map(move |(name, spec)| match &spec.kind {
                    SecretKind::GoogleUser(user)
                        if user.sub == sub && user.project() == project =>
                    {
                        Some(SecretRef::new(owner.clone(), name.clone()))
                    }
                    _ => None,
                })
        })
        .collect()
}

/// The Google sign-in stored at `secret`: who, the nonce its refresh token was sealed with
/// (new at every store), and the refresh token, or why it cannot be read.
pub(crate) fn sign_in_at(
    policy: &PersistentPolicy,
    secret: &SecretRef,
) -> Option<(GoogleUser, Vec<u8>, Result<Secret, String>)> {
    let spec = policy.definitions().secret(&secret.owner, &secret.name)?;
    let (SecretKind::GoogleUser(user), SecretSource::Stored { nonce, .. }) =
        (&spec.kind, &spec.source)
    else {
        return None;
    };
    let refresh = crate::secrets::read_source(secret, &spec.source).map_err(|e| e.to_string());
    Some((user.clone(), nonce.clone(), refresh))
}

/// The kind of the secret already at `secret` when it is no Google sign-in, which a sign-in
/// would destroy; a sign-in replaces only a sign-in.
pub fn other_secret_at(policy: &PersistentPolicy, secret: &SecretRef) -> Option<&'static str> {
    policy
        .definitions()
        .secret(&secret.owner, &secret.name)
        .map(|spec| &spec.kind)
        .filter(|kind| !matches!(kind, SecretKind::GoogleUser(_)))
        .map(SecretKind::name)
}

/// Why a sign-in is not stored at `secret`, which holds a `kind` already.
pub fn taken(secret: &SecretRef, kind: &str) -> String {
    format!(
        "{secret} is a {kind} already; sign in under another name (--name), or remove it first (mondenkind user secret rm {})",
        secret.name
    )
}

/// Whether `redirect_uri` is one the CLI waits at: `http://127.0.0.1:<port>/<path>` or
/// `http://[::1]:<port>/<path>`, with no query and no fragment.
pub fn check_redirect_uri(redirect_uri: &str) -> Result<(), String> {
    LoopbackRedirect::parse(redirect_uri, false)
        .map(|_| ())
        .map_err(|why| {
            format!(
                "redirect_uri {redirect_uri:?}: {why}; write http://127.0.0.1:<port>/<path> or http://[::1]:<port>/<path>"
            )
        })
}

/// The scopes a sign-in asks for, written out: `openid` and `email` to know who signed in,
/// then `requested`, in short names (`gmail.readonly`) or written out
/// (`https://mail.google.com/`), without repeats.
pub fn scopes_to_ask(requested: &[String]) -> Result<Vec<String>, String> {
    let mut scopes: Vec<String> = IDENTITY_SCOPES.iter().map(|s| (*s).to_owned()).collect();
    for scope in requested {
        let full = full_scope(scope)?;
        if !scopes.contains(&full) {
            scopes.push(full);
        }
    }
    Ok(scopes)
}

/// `scope` written out.
fn full_scope(scope: &str) -> Result<String, String> {
    let scope = scope.trim();
    if matches!(scope, "openid" | "email" | "profile") {
        return Ok(scope.to_owned());
    }
    if let Some(rest) = scope.strip_prefix("https://") {
        if rest.is_empty() || !scope.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(format!("scope {scope:?} is not a scope"));
        }
        return Ok(scope.to_owned());
    }
    if scope.is_empty()
        || !scope
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(format!(
            "scope {scope:?} is not a scope; write gmail.readonly for {SCOPE_PREFIX}gmail.readonly, or a scope written out"
        ));
    }
    Ok(format!("{SCOPE_PREFIX}{scope}"))
}

/// `scope` in its short name, where it has one.
fn short_scope(scope: &str) -> &str {
    scope.strip_prefix(SCOPE_PREFIX).unwrap_or(scope)
}

/// `scope` as Google gives it back: `email` and `profile` come back as the userinfo scopes
/// they stand for.
fn as_granted(scope: &str) -> String {
    match scope {
        "email" => format!("{SCOPE_PREFIX}userinfo.email"),
        "profile" => format!("{SCOPE_PREFIX}userinfo.profile"),
        other => other.to_owned(),
    }
}

/// The scopes Google allowed, short, from the answer's `scope`; what was asked for when the
/// answer does not say, as Google then means.
fn granted(scope: Option<&str>, asked: &[String]) -> Vec<String> {
    let granted: BTreeSet<String> = match scope {
        Some(scope) => scope
            .split_ascii_whitespace()
            .map(|s| short_scope(s).to_owned())
            .collect(),
        None => asked
            .iter()
            .map(|s| short_scope(&as_granted(s)).to_owned())
            .collect(),
    };
    granted.into_iter().collect()
}

/// What was asked for and not allowed, short: scopes left out on the consent screen.
fn missing(asked: &[String], scope: Option<&str>) -> Vec<String> {
    let Some(scope) = scope else {
        return Vec::new();
    };
    let granted: BTreeSet<&str> = scope.split_ascii_whitespace().collect();
    asked
        .iter()
        .filter(|asked| !granted.contains(as_granted(asked).as_str()))
        .map(|asked| short_scope(asked).to_owned())
        .collect()
}

/// What a sign-in is, for people: who, and what it may do beyond saying who.
fn description(user: &GoogleUser) -> String {
    let scopes: Vec<&str> = user
        .scopes
        .iter()
        .map(String::as_str)
        .filter(|scope| {
            !matches!(
                *scope,
                "openid" | "email" | "profile" | "userinfo.email" | "userinfo.profile"
            )
        })
        .collect();
    if scopes.is_empty() {
        user.who().to_owned()
    } else {
        format!("{} ({})", user.who(), scopes.join(", "))
    }
}

/// Who an ID token says signed in.
struct Identity {
    sub: String,
    email: Option<String>,
}

/// Who signed in, from an ID token the token endpoint gave: it must be Google's (`iss`) and
/// for `client_id` (`aud`). Its signature is not checked: it came from Google over TLS.
fn identity(id_token: &str, client_id: &str) -> Result<Identity, String> {
    #[derive(Deserialize)]
    struct Claims {
        iss: String,
        aud: Audience,
        sub: String,
        #[serde(default)]
        email: Option<String>,
    }
    let claims: Claims = id_token_claims(id_token)?;
    if !ISSUERS.contains(&claims.iss.as_str()) {
        return Err(format!("the ID token is from {:?}, not Google", claims.iss));
    }
    if !claims.aud.contains(client_id) {
        return Err("the ID token is for another client".to_owned());
    }
    if claims.sub.trim().is_empty() {
        return Err("the ID token names nobody".to_owned());
    }
    Ok(Identity {
        sub: claims.sub,
        email: claims.email.filter(|email| !email.trim().is_empty()),
    })
}

/// Forgets sign-ins finished long enough ago, and those that waited too long for a code.
fn prune(logins: &mut HashMap<String, Login>, now: Timestamp) {
    logins.retain(|_, login| match login.finished_at {
        Some(at) => now.duration_since(at) < KEEP_FINISHED,
        None => login.view.state != api::GoogleLoginState::Waiting || now < login.view.expires_at,
    });
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeMap;

    use axum::extract::State;
    use axum::routing::post;
    use axum::{Json, Router};
    use bytes::Bytes;
    use mondenkind_core::Attachment;
    use mondenkind_store::Definitions;
    use mondenkind_store::google::GoogleOauthClientConfig;
    use serde_json::{Value, json};

    use super::*;

    pub(crate) const CLIENT_ID: &str = "1234-abcd.apps.googleusercontent.com";
    const REDIRECT: &str = "http://127.0.0.1:8123/callback";

    /// How the fake Google answers a code.
    #[derive(Clone, Default)]
    pub(crate) enum Answer {
        /// Tokens for `sub`, with the scopes asked for but `left_out`.
        #[default]
        Grant,
        /// As `Grant`, of another Google account.
        GrantOther,
        /// As `Grant`, without a refresh token.
        NoRefresh,
        /// An ID token for another client.
        OtherAudience,
        /// An OAuth error.
        Refuse,
    }

    /// Something done in the middle of a call to the fake Google.
    pub(crate) type Hook = Box<dyn FnOnce() + Send>;

    /// A code's answer held by the fake Google: `started` is told when the code is traded,
    /// and the answer goes once `release` is.
    #[derive(Clone, Default)]
    pub(crate) struct Gate {
        pub(crate) started: Arc<tokio::sync::Notify>,
        pub(crate) release: Arc<tokio::sync::Notify>,
    }

    /// Holds the answer to `code` until the test lets it go.
    fn gate(fake: &Fake, code: &str) -> Gate {
        let gate = Gate::default();
        fake.gates
            .lock()
            .unwrap()
            .insert(code.to_owned(), gate.clone());
        gate
    }

    #[derive(Default)]
    pub(crate) struct Fake {
        pub(crate) answer: Mutex<Answer>,
        /// Scopes the person leaves out on the consent screen.
        pub(crate) left_out: Mutex<Vec<String>>,
        /// The form of every call to the token endpoint.
        pub(crate) calls: Mutex<Vec<HashMap<String, String>>>,
        /// The tokens revoked.
        pub(crate) revoked: Mutex<Vec<String>>,
        /// The code challenge each code was given for, by code.
        pub(crate) challenges: Mutex<HashMap<String, String>>,
        /// Codes handed out so far.
        pub(crate) codes: Mutex<u32>,
        /// Access tokens made from refresh tokens so far.
        pub(crate) renewals: Mutex<u32>,
        /// Refresh tokens are refused, as when the person revoked the sign-in.
        pub(crate) refuse_refresh: Mutex<bool>,
        /// Renewals give a new refresh token.
        pub(crate) rotate: Mutex<bool>,
        /// Done while a renewal is under way, before Google answers it.
        pub(crate) during_renewal: Mutex<Option<Hook>>,
        /// How a code is answered, by code, instead of `answer`.
        pub(crate) answers: Mutex<HashMap<String, Answer>>,
        /// The codes whose answer is held until the test lets it go.
        pub(crate) gates: Mutex<HashMap<String, Gate>>,
        /// Revocations fail, as when Google does not answer.
        pub(crate) refuse_revoke: Mutex<bool>,
        /// The next renewal's answer, held until the test lets it go.
        pub(crate) renewal_gate: Mutex<Option<Gate>>,
        /// Done while a code is traded, before Google answers.
        pub(crate) during_exchange: Mutex<Option<Hook>>,
    }

    fn form(body: &Bytes) -> HashMap<String, String> {
        form_urlencoded::parse(body).into_owned().collect()
    }

    /// An ID token as Google's token endpoint gives one, unsigned for the test's sake.
    pub(crate) fn id_token(claims: Value) -> String {
        let part = |value: &Value| URL_SAFE_NO_PAD.encode(value.to_string());
        format!(
            "{}.{}.c2ln",
            part(&json!({ "alg": "RS256", "kid": "k" })),
            part(&claims)
        )
    }

    async fn token(State(fake): State<Arc<Fake>>, body: Bytes) -> (http::StatusCode, Json<Value>) {
        let form = form(&body);
        fake.calls.lock().unwrap().push(form.clone());
        if form["grant_type"] == "refresh_token" {
            assert_eq!(form["client_secret"], "GOCSPX-secret");
            if *fake.refuse_refresh.lock().unwrap() {
                return (
                    http::StatusCode::BAD_REQUEST,
                    Json(json!({
                        "error": "invalid_grant",
                        "error_description": "Token has been expired or revoked.",
                    })),
                );
            }
            let gate = fake.renewal_gate.lock().unwrap().take();
            if let Some(gate) = gate {
                gate.started.notify_one();
                gate.release.notified().await;
            }
            let during = fake.during_renewal.lock().unwrap().take();
            if let Some(during) = during {
                during();
            }
            let n = {
                let mut renewals = fake.renewals.lock().unwrap();
                *renewals += 1;
                *renewals
            };
            let mut answer = json!({
                "access_token": format!("ya29.{n}-from-{}", form["refresh_token"]),
                "expires_in": 3599,
                "token_type": "Bearer",
                "scope": "openid",
            });
            if *fake.rotate.lock().unwrap() {
                answer["refresh_token"] = json!(format!("1//rotated-{n}"));
            }
            return (http::StatusCode::OK, Json(answer));
        }
        assert_eq!(form["grant_type"], "authorization_code");
        // PKCE: the verifier is the one the challenge in the authorization URL was made of.
        let challenge = fake.challenges.lock().unwrap()[&form["code"]].clone();
        assert_eq!(
            URL_SAFE_NO_PAD.encode(ring::digest::digest(
                &ring::digest::SHA256,
                form["code_verifier"].as_bytes()
            )),
            challenge
        );
        let gate = fake.gates.lock().unwrap().get(&form["code"]).cloned();
        if let Some(gate) = gate {
            gate.started.notify_one();
            gate.release.notified().await;
        }
        let during = fake.during_exchange.lock().unwrap().take();
        if let Some(during) = during {
            during();
        }
        let answer = fake
            .answers
            .lock()
            .unwrap()
            .get(&form["code"])
            .cloned()
            .unwrap_or_else(|| fake.answer.lock().unwrap().clone());
        let (sub, aud) = match answer {
            Answer::Refuse => {
                return (
                    http::StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "invalid_grant", "error_description": "Bad Request" })),
                );
            }
            Answer::GrantOther => ("2000", form["client_id"].as_str()),
            Answer::OtherAudience => ("1078", "5678-efgh.apps.googleusercontent.com"),
            Answer::Grant | Answer::NoRefresh => ("1078", form["client_id"].as_str()),
        };
        let left_out = fake.left_out.lock().unwrap().clone();
        let scope: Vec<String> = fake.challenges.lock().unwrap()
            [&format!("scope:{}", form["code"])]
            .split(' ')
            .map(as_granted)
            .filter(|scope| !left_out.contains(scope))
            .collect();
        let mut answer_body = json!({
            "access_token": format!("ya29.{}", form["code"]),
            "expires_in": 3599,
            "token_type": "Bearer",
            "scope": scope.join(" "),
            "id_token": id_token(json!({
                "iss": "https://accounts.google.com",
                "aud": aud,
                "sub": sub,
                "email": "alice@example.com",
            })),
        });
        if !matches!(answer, Answer::NoRefresh) {
            answer_body["refresh_token"] = json!(format!("1//refresh-{}", form["code"]));
        }
        (http::StatusCode::OK, Json(answer_body))
    }

    async fn revoke(State(fake): State<Arc<Fake>>, body: Bytes) -> http::StatusCode {
        if *fake.refuse_revoke.lock().unwrap() {
            return http::StatusCode::SERVICE_UNAVAILABLE;
        }
        fake.revoked
            .lock()
            .unwrap()
            .push(form(&body)["token"].clone());
        http::StatusCode::OK
    }

    pub(crate) async fn fake_google() -> (Arc<Fake>, String) {
        let fake = Arc::new(Fake::default());
        let router = Router::new()
            .route("/token", post(token))
            .route("/revoke", post(revoke))
            .with_state(fake.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        (fake, format!("http://{address}"))
    }

    fn alice() -> UserId {
        UserId::new("alice").unwrap()
    }

    pub(crate) fn client() -> GoogleOauthClient {
        GoogleOauthClient::from_config(GoogleOauthClientConfig {
            client_id: CLIENT_ID.into(),
        })
        .unwrap()
    }

    /// Definitions where alice keeps the client `user:alice/google-login`, its secret in a
    /// file.
    pub(crate) fn definitions() -> Definitions {
        let client_secret =
            std::env::temp_dir().join(format!("mondenkind-google-secret-{}", uuid::Uuid::new_v4()));
        std::fs::write(&client_secret, "GOCSPX-secret\n").unwrap();
        let owner = Principal::User(alice());
        Definitions {
            attachments: BTreeMap::from([(owner.clone(), Attachment::default())]),
            secrets: BTreeMap::from([(
                owner,
                BTreeMap::from([(
                    SecretName::new("google-login").unwrap(),
                    SecretSpec {
                        kind: SecretKind::GoogleOauthClient(client()),
                        source: SecretSource::File(client_secret),
                        description: String::new(),
                        readable: false,
                    },
                )]),
            )]),
            ..Definitions::default()
        }
    }

    async fn logins() -> (Arc<Logins>, Arc<Fake>, SharedPolicy) {
        logins_waiting(WAIT_FOR_CLIENT).await
    }

    /// As [`logins`], waiting at most `wait` for a turn with the client.
    async fn logins_waiting(wait: std::time::Duration) -> (Arc<Logins>, Arc<Fake>, SharedPolicy) {
        crate::secrets::test_vault();
        let (fake, base) = fake_google().await;
        let definitions = definitions();
        let policy =
            crate::state::shared_in_memory_with(definitions.policy().unwrap(), definitions);
        let google = Arc::new(crate::google::tests::test_google(base));
        let logins = Arc::new(Logins::new(policy.clone(), google).waiting_at_most(wait));
        (logins, fake, policy)
    }

    /// Makes alice's `google-login` another client, as an administrator changing the
    /// definitions would.
    fn replace_client(policy: &SharedPolicy) {
        let mut definitions = definitions();
        let spec = definitions
            .secrets
            .get_mut(&Principal::User(alice()))
            .unwrap()
            .get_mut(&SecretName::new("google-login").unwrap())
            .unwrap();
        spec.kind = SecretKind::GoogleOauthClient(GoogleOauthClient {
            client_id: "5678-efgh.apps.googleusercontent.com".into(),
        });
        let store = read(policy).store().clone();
        *write(policy) =
            crate::state::PersistentPolicy::new(definitions.policy().unwrap(), definitions, store);
    }

    async fn start(logins: &Logins, name: &str) -> api::GoogleLogin {
        logins
            .start(
                alice(),
                "user:alice/google-login".parse().unwrap(),
                client(),
                SecretName::new(name).unwrap(),
                scopes_to_ask(&["gmail.readonly".into(), "calendar.events".into()]).unwrap(),
                REDIRECT.into(),
            )
            .await
            .unwrap()
    }

    /// The query of the authorization URL.
    fn query(login: &api::GoogleLogin) -> HashMap<String, String> {
        let (base, query) = login.authorization_url.split_once('?').unwrap();
        assert_eq!(base, AUTHORIZATION_URL);
        form_urlencoded::parse(query.as_bytes())
            .into_owned()
            .collect()
    }

    /// Has the fake Google send the person back with a code for `login`, as Google does
    /// once they consent; the code and the state it came with.
    pub(crate) fn consent(fake: &Fake, login: &api::GoogleLogin) -> (String, String) {
        let query = query(login);
        let code = {
            let mut codes = fake.codes.lock().unwrap();
            *codes += 1;
            format!("4/code-{codes}")
        };
        let mut challenges = fake.challenges.lock().unwrap();
        challenges.insert(code.clone(), query["code_challenge"].clone());
        challenges.insert(format!("scope:{code}"), query["scope"].clone());
        (code, query["state"].clone())
    }

    async fn hand_over(
        logins: &Arc<Logins>,
        fake: &Fake,
        login: &api::GoogleLogin,
    ) -> api::GoogleLogin {
        let (code, state) = consent(fake, login);
        logins
            .code(&login.id, &alice(), code, &state)
            .await
            .unwrap()
    }

    fn stored(policy: &SharedPolicy, secret: &str) -> (GoogleUser, String, String) {
        let policy = read(policy);
        let secret: SecretRef = secret.parse().unwrap();
        let spec = crate::secrets::spec(&policy, &secret).unwrap();
        let SecretKind::GoogleUser(user) = &spec.kind else {
            panic!("{:?}", spec.kind);
        };
        let refresh = crate::secrets::read_source(&secret, &spec.source).unwrap();
        (
            user.clone(),
            spec.description.clone(),
            refresh.expose().to_owned(),
        )
    }

    #[tokio::test]
    async fn a_sign_in_is_stored_as_the_persons_refresh_token() {
        let (logins, fake, policy) = logins().await;
        let started = start(&logins, "google").await;
        assert_eq!(started.state, api::GoogleLoginState::Waiting);
        assert_eq!(started.secret, "user:alice/google");
        assert_eq!(started.redirect_uri, REDIRECT);
        let query = query(&started);
        assert_eq!(query["client_id"], CLIENT_ID);
        assert_eq!(query["redirect_uri"], REDIRECT);
        assert_eq!(query["response_type"], "code");
        assert_eq!(
            query["scope"],
            "openid email https://www.googleapis.com/auth/gmail.readonly https://www.googleapis.com/auth/calendar.events"
        );
        assert_eq!(query["code_challenge_method"], "S256");
        assert_eq!(query["access_type"], "offline");
        assert_eq!(query["prompt"], "consent");
        assert_eq!(query["state"].len(), 43);
        // Only who started it sees it.
        assert_eq!(logins.view(&started.id, &UserId::new("bob").unwrap()), None);

        // The person leaves Calendar out on the consent screen.
        *fake.left_out.lock().unwrap() =
            vec!["https://www.googleapis.com/auth/calendar.events".to_owned()];
        let (code, state) = consent(&fake, &started);
        // Another person's, or another sign-in's, is not taken; the sign-in waits on.
        assert!(matches!(
            logins
                .code(
                    &started.id,
                    &UserId::new("bob").unwrap(),
                    code.clone(),
                    &state
                )
                .await,
            Err(CodeError::Unknown { .. })
        ));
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
        assert_eq!(done.state, api::GoogleLoginState::Done, "{done:?}");
        assert_eq!(done.account.as_deref(), Some("alice@example.com"));
        assert_eq!(done.scopes, ["gmail.readonly", "openid", "userinfo.email"]);
        assert_eq!(done.missing, ["calendar.events"]);
        assert_eq!(logins.view(&started.id, &alice()), Some(done));
        // One code a sign-in: not again, not even the same one.
        assert!(matches!(
            logins.code(&started.id, &alice(), code, &state).await,
            Err(CodeError::NotWaiting)
        ));

        // The code is traded with the client secret, the verifier and the same
        // redirect_uri.
        let calls = fake.calls.lock().unwrap().clone();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0]["client_id"], CLIENT_ID);
        assert_eq!(calls[0]["client_secret"], "GOCSPX-secret");
        assert_eq!(calls[0]["redirect_uri"], REDIRECT);
        assert!(fake.revoked.lock().unwrap().is_empty());

        let (user, description, refresh) = stored(&policy, "user:alice/google");
        assert_eq!(user.client.to_string(), "user:alice/google-login");
        assert_eq!(user.client_id, CLIENT_ID);
        assert_eq!(user.sub, "1078");
        assert_eq!(user.email.as_deref(), Some("alice@example.com"));
        assert_eq!(user.scopes, ["gmail.readonly", "openid", "userinfo.email"]);
        assert_eq!(description, "alice@example.com (gmail.readonly)");
        assert_eq!(refresh, "1//refresh-4/code-1");
        {
            let policy = read(&policy);
            let trail = policy
                .store()
                .audit_since(Timestamp::now() - SignedDuration::from_hours(1), None)
                .unwrap();
            let stored: Vec<_> = trail.iter().filter(|e| e.kind == "secret.stored").collect();
            assert_eq!(stored.len(), 1);
            assert_eq!(stored[0].actor.as_deref(), Some("alice"));
        }

        // Signing in again under the name replaces the sign-in.
        *fake.left_out.lock().unwrap() = Vec::new();
        let again = start(&logins, "google").await;
        let again = hand_over(&logins, &fake, &again).await;
        assert_eq!(again.state, api::GoogleLoginState::Done, "{again:?}");
        assert!(again.missing.is_empty());
        let (user, _, refresh) = stored(&policy, "user:alice/google");
        assert_eq!(refresh, "1//refresh-4/code-2");
        assert!(user.scopes.contains(&"calendar.events".to_owned()));
    }

    #[tokio::test]
    async fn signing_in_again_through_the_client_ends_the_sign_in_before_first() {
        let (logins, fake, policy) = logins().await;
        let first = start(&logins, "google").await;
        assert_eq!(first.replaced, None);
        hand_over(&logins, &fake, &first).await;
        // Signing in again through the same client: the one before is ended, and
        // forgotten, before the browser goes to Google.
        let again = start(&logins, "google").await;
        assert_eq!(
            again.replaced,
            Some(api::SignInEnd {
                state: api::SignInEndState::Ended,
                reason: None,
                service: api::SignInService::Google,
            })
        );
        assert_eq!(*fake.revoked.lock().unwrap(), ["1//refresh-4/code-1"]);
        let secret: SecretRef = "user:alice/google".parse().unwrap();
        assert!(crate::secrets::spec(&read(&policy), &secret).is_err());
        {
            let policy = read(&policy);
            let trail = policy
                .store()
                .audit_since(Timestamp::now() - SignedDuration::from_hours(1), None)
                .unwrap();
            assert!(trail.iter().any(|e| e.kind == "secret.deleted"));
        }
        // It goes on, and is stored; what it says of the one before stays.
        let done = hand_over(&logins, &fake, &again).await;
        assert_eq!(done.state, api::GoogleLoginState::Done);
        assert_eq!(done.replaced, again.replaced);
        let (_, _, refresh) = stored(&policy, "user:alice/google");
        assert_eq!(refresh, "1//refresh-4/code-2");

        // Google does not answer: the one before is not ended, which is said with where to
        // end it by hand, and is forgotten here all the same.
        *fake.refuse_revoke.lock().unwrap() = true;
        let third = start(&logins, "google").await;
        let replaced = third.replaced.clone().unwrap();
        assert_eq!(replaced.state, api::SignInEndState::Alive);
        assert!(
            replaced
                .reason
                .as_deref()
                .unwrap()
                .ends_with("end it at https://myaccount.google.com/permissions"),
            "{replaced:?}"
        );
        assert!(crate::secrets::spec(&read(&policy), &secret).is_err());
        assert_eq!(
            hand_over(&logins, &fake, &third).await.state,
            api::GoogleLoginState::Done
        );
        let (_, _, refresh) = stored(&policy, "user:alice/google");
        assert_eq!(refresh, "1//refresh-4/code-3");
        assert_eq!(fake.revoked.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn signing_in_again_through_another_project_ends_the_one_before_once_stored() {
        let (logins, fake, policy) = logins().await;
        let other_ref: SecretRef = "user:alice/google-login-2".parse().unwrap();
        let other = GoogleOauthClient {
            client_id: "5678-efgh.apps.googleusercontent.com".into(),
        };
        crate::google::tests::store(
            &policy,
            &other_ref,
            SecretKind::GoogleOauthClient(other.clone()),
            "GOCSPX-secret",
        );
        let first = start(&logins, "google").await;
        hand_over(&logins, &fake, &first).await;
        // Through another client: another grant, so the one before stays until the new one
        // is stored.
        let again = logins
            .start(
                alice(),
                other_ref,
                other,
                SecretName::new("google").unwrap(),
                scopes_to_ask(&["gmail.readonly".into()]).unwrap(),
                REDIRECT.into(),
            )
            .await
            .unwrap();
        assert_eq!(again.replaced, None);
        assert!(fake.revoked.lock().unwrap().is_empty());
        let (user, _, _) = stored(&policy, "user:alice/google");
        assert_eq!(user.client_id, CLIENT_ID);
        let done = hand_over(&logins, &fake, &again).await;
        assert_eq!(done.state, api::GoogleLoginState::Done, "{done:?}");
        assert_eq!(
            done.replaced.map(|end| end.state),
            Some(api::SignInEndState::Ended)
        );
        assert_eq!(*fake.revoked.lock().unwrap(), ["1//refresh-4/code-1"]);
        let (user, _, refresh) = stored(&policy, "user:alice/google");
        assert_eq!(user.client_id, "5678-efgh.apps.googleusercontent.com");
        assert_eq!(refresh, "1//refresh-4/code-2");
    }

    #[tokio::test]
    async fn another_client_of_the_same_project_is_the_same_grant() {
        let (logins, fake, policy) = logins().await;
        let sibling_ref: SecretRef = "user:alice/google-login-2".parse().unwrap();
        let sibling = GoogleOauthClient {
            client_id: "1234-other.apps.googleusercontent.com".into(),
        };
        crate::google::tests::store(
            &policy,
            &sibling_ref,
            SecretKind::GoogleOauthClient(sibling.clone()),
            "GOCSPX-secret",
        );
        let first = start(&logins, "google").await;
        hand_over(&logins, &fake, &first).await;
        // Through another client of project 1234: revoking later would end the new one too,
        // so the one before is ended, and forgotten, when the new one starts.
        let again = logins
            .start(
                alice(),
                sibling_ref.clone(),
                sibling.clone(),
                SecretName::new("google").unwrap(),
                scopes_to_ask(&["gmail.readonly".into()]).unwrap(),
                REDIRECT.into(),
            )
            .await
            .unwrap();
        assert_eq!(
            again.replaced.as_ref().map(|end| end.state),
            Some(api::SignInEndState::Ended)
        );
        assert_eq!(*fake.revoked.lock().unwrap(), ["1//refresh-4/code-1"]);
        let secret: SecretRef = "user:alice/google".parse().unwrap();
        assert!(crate::secrets::spec(&read(&policy), &secret).is_err());
        let done = hand_over(&logins, &fake, &again).await;
        assert_eq!(done.state, api::GoogleLoginState::Done, "{done:?}");
        assert_eq!(fake.revoked.lock().unwrap().len(), 1);
        // And one sign-in per account and project: the same account through the first
        // client under another name is refused.
        let second = start(&logins, "google-again").await;
        let refused = hand_over(&logins, &fake, &second).await;
        assert_eq!(refused.state, api::GoogleLoginState::Failed);
        assert!(
            refused
                .reason
                .as_deref()
                .unwrap()
                .contains("through a client of this project already"),
            "{refused:?}"
        );
    }

    #[tokio::test]
    async fn a_sign_in_stored_meanwhile_under_the_name_is_ended_when_replaced() {
        let (logins, fake, policy) = logins().await;
        // Two sign-ins under the name, started before either is stored, finished as two
        // accounts: the second replaces the first, and ends it, its grant being another.
        let first = start(&logins, "google").await;
        let second = start(&logins, "google").await;
        assert_eq!(
            hand_over(&logins, &fake, &first).await.state,
            api::GoogleLoginState::Done
        );
        *fake.answer.lock().unwrap() = Answer::GrantOther;
        let done = hand_over(&logins, &fake, &second).await;
        assert_eq!(done.state, api::GoogleLoginState::Done, "{done:?}");
        assert_eq!(
            done.replaced.map(|end| end.state),
            Some(api::SignInEndState::Ended)
        );
        assert_eq!(*fake.revoked.lock().unwrap(), ["1//refresh-4/code-1"]);
        let (user, _, refresh) = stored(&policy, "user:alice/google");
        assert_eq!(
            (user.sub.as_str(), refresh.as_str()),
            ("2000", "1//refresh-4/code-2")
        );

        // The same account twice (the first, free again): one grant, and the one replaced
        // is not ended.
        *fake.answer.lock().unwrap() = Answer::Grant;
        let third = start(&logins, "google-work").await;
        let fourth = start(&logins, "google-work").await;
        hand_over(&logins, &fake, &third).await;
        let done = hand_over(&logins, &fake, &fourth).await;
        assert_eq!(done.state, api::GoogleLoginState::Done, "{done:?}");
        assert_eq!(done.replaced, None);
        assert_eq!(fake.revoked.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_sign_in_ended_at_the_start_and_another_left_alive_once_stored_are_both_said() {
        let (logins, fake, policy) = logins().await;
        let first = start(&logins, "google").await;
        hand_over(&logins, &fake, &first).await;
        // Signing in again: the first is ended at the start, and said then.
        let again = start(&logins, "google").await;
        assert_eq!(
            again.replaced.as_ref().map(|end| end.state),
            Some(api::SignInEndState::Ended)
        );
        assert!(!again.replaced_when_stored);
        // Meanwhile another account signs in under the name.
        let meanwhile = start(&logins, "google").await;
        assert_eq!(meanwhile.replaced, None);
        *fake.answer.lock().unwrap() = Answer::GrantOther;
        let stored_meanwhile = hand_over(&logins, &fake, &meanwhile).await;
        assert_eq!(stored_meanwhile.state, api::GoogleLoginState::Done);
        let (user, _, _) = stored(&policy, "user:alice/google");
        assert_eq!(user.sub, "2000");
        // Signing in again goes on, and replaces that one, which Google does not end: that is
        // said now, with where to end it by hand, instead of what was said at the start.
        *fake.answer.lock().unwrap() = Answer::Grant;
        *fake.refuse_revoke.lock().unwrap() = true;
        let done = hand_over(&logins, &fake, &again).await;
        assert_eq!(done.state, api::GoogleLoginState::Done, "{done:?}");
        let replaced = done.replaced.clone().unwrap();
        assert_eq!(replaced.state, api::SignInEndState::Alive);
        assert!(
            replaced
                .reason
                .as_deref()
                .unwrap()
                .ends_with("end it at https://myaccount.google.com/permissions"),
            "{replaced:?}"
        );
        assert!(done.replaced_when_stored);
        let (user, _, _) = stored(&policy, "user:alice/google");
        assert_eq!(user.sub, "1078");
        assert_eq!(*fake.revoked.lock().unwrap(), ["1//refresh-4/code-1"]);
    }

    #[tokio::test]
    async fn a_sign_in_replaced_is_not_ended_when_its_grant_is_kept_by_then() {
        let (logins, fake, policy) = logins().await;
        let first = start(&logins, "google").await;
        let second = start(&logins, "google").await;
        hand_over(&logins, &fake, &first).await;
        // The second, another account, replaces the first; before it is alone with the
        // project to end it, a sign-in of the first's grant is kept under another name.
        let held = logins.project_lock(CLIENT_ID).read_owned().await;
        *fake.answer.lock().unwrap() = Answer::GrantOther;
        let (code, state) = consent(&fake, &second);
        let finishing = {
            let logins = logins.clone();
            let id = second.id.clone();
            tokio::spawn(async move { logins.code(&id, &alice(), code, &state).await })
        };
        logins.before_revoking.notified().await;
        let first_account = GoogleUser {
            client: "user:alice/google-login".parse().unwrap(),
            client_id: CLIENT_ID.into(),
            sub: "1078".into(),
            email: Some("alice@example.com".into()),
            scopes: vec!["openid".into()],
        };
        crate::google::tests::store(
            &policy,
            &"user:alice/google-kept".parse().unwrap(),
            SecretKind::GoogleUser(first_account),
            "1//refresh-kept",
        );
        drop(held);
        let done = finishing.await.unwrap().unwrap();
        assert_eq!(done.state, api::GoogleLoginState::Done, "{done:?}");
        // Ending it would end the one kept: not done.
        assert_eq!(done.replaced, None);
        assert!(fake.revoked.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn one_sign_in_is_kept_for_an_account_and_a_client() {
        let (logins, fake, policy) = logins().await;
        let first = start(&logins, "google").await;
        assert_eq!(
            hand_over(&logins, &fake, &first).await.state,
            api::GoogleLoginState::Done
        );
        // The same account through the same client under another name: refused, and what
        // Google gave is dropped, not revoked, which would end the first.
        let second = start(&logins, "google-work").await;
        let refused = hand_over(&logins, &fake, &second).await;
        assert_eq!(refused.state, api::GoogleLoginState::Failed);
        let reason = refused.reason.unwrap();
        assert!(
            reason.contains(
                "signed in through a client of this project already, as user:alice/google"
            ),
            "{reason}"
        );
        assert!(fake.revoked.lock().unwrap().is_empty());
        let secret: SecretRef = "user:alice/google-work".parse().unwrap();
        assert!(crate::secrets::spec(&read(&policy), &secret).is_err());
        // Another account is another grant.
        *fake.answer.lock().unwrap() = Answer::GrantOther;
        let other = start(&logins, "google-work").await;
        assert_eq!(
            hand_over(&logins, &fake, &other).await.state,
            api::GoogleLoginState::Done
        );
    }

    #[tokio::test]
    async fn a_sign_in_without_a_refresh_token_is_not_kept() {
        let (logins, fake, policy) = logins().await;
        *fake.answer.lock().unwrap() = Answer::NoRefresh;
        let started = start(&logins, "google").await;
        let failed = hand_over(&logins, &fake, &started).await;
        assert_eq!(failed.state, api::GoogleLoginState::Failed);
        assert!(
            failed
                .reason
                .as_deref()
                .unwrap()
                .contains("no refresh token"),
            "{failed:?}"
        );
        // Nothing of the account is kept, so its access token is revoked.
        assert_eq!(*fake.revoked.lock().unwrap(), ["ya29.4/code-1"]);
        let secret: SecretRef = "user:alice/google".parse().unwrap();
        assert!(crate::secrets::spec(&read(&policy), &secret).is_err());

        // With a sign-in of the account kept, revoking would end it: not done.
        *fake.answer.lock().unwrap() = Answer::Grant;
        let kept = start(&logins, "google").await;
        assert_eq!(
            hand_over(&logins, &fake, &kept).await.state,
            api::GoogleLoginState::Done
        );
        *fake.answer.lock().unwrap() = Answer::NoRefresh;
        let again = start(&logins, "google-again").await;
        let failed = hand_over(&logins, &fake, &again).await;
        assert_eq!(failed.state, api::GoogleLoginState::Failed);
        assert_eq!(fake.revoked.lock().unwrap().len(), 1);
        let (_, _, refresh) = stored(&policy, "user:alice/google");
        assert_eq!(refresh, "1//refresh-4/code-2");
    }

    #[tokio::test]
    async fn revoking_waits_for_a_sign_in_through_the_client_under_way() {
        let (logins, fake, policy) = logins().await;
        // One sign-in is held while Google answers it; another, of the same account, gets
        // no refresh token meanwhile.
        let slow = start(&logins, "google").await;
        let (slow_code, slow_state) = consent(&fake, &slow);
        let held = gate(&fake, &slow_code);
        let failing = start(&logins, "google-again").await;
        let (failing_code, failing_state) = consent(&fake, &failing);
        fake.answers
            .lock()
            .unwrap()
            .insert(failing_code.clone(), Answer::NoRefresh);
        let slow_done = {
            let logins = logins.clone();
            let id = slow.id.clone();
            tokio::spawn(async move { logins.code(&id, &alice(), slow_code, &slow_state).await })
        };
        held.started.notified().await;
        let failed = {
            let logins = logins.clone();
            let id = failing.id.clone();
            tokio::spawn(async move {
                logins
                    .code(&id, &alice(), failing_code, &failing_state)
                    .await
            })
        };
        // It would revoke, and waits to be alone with the client: the slow one goes on, and
        // is stored first.
        logins.before_revoking.notified().await;
        held.release.notify_one();
        let done = slow_done.await.unwrap().unwrap();
        assert_eq!(done.state, api::GoogleLoginState::Done, "{done:?}");
        let failed = failed.await.unwrap().unwrap();
        assert_eq!(failed.state, api::GoogleLoginState::Failed);
        // Looked at again once alone: the slow one is kept, which revoking would end.
        assert!(fake.revoked.lock().unwrap().is_empty());
        let (_, _, refresh) = stored(&policy, "user:alice/google");
        assert_eq!(refresh, "1//refresh-4/code-1");
    }

    #[tokio::test]
    async fn a_sign_in_kept_spares_the_wait_to_revoke() {
        let (logins, fake, _policy) = logins().await;
        let kept = start(&logins, "google").await;
        assert_eq!(
            hand_over(&logins, &fake, &kept).await.state,
            api::GoogleLoginState::Done
        );
        // Another sign-in through the client is under way; one of the kept account gets no
        // refresh token. Nothing is to be revoked, so it does not wait for the other.
        let _other = logins.project_lock(CLIENT_ID).read_owned().await;
        *fake.answer.lock().unwrap() = Answer::NoRefresh;
        let again = start(&logins, "google-again").await;
        let (code, state) = consent(&fake, &again);
        let failed = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            logins.code(&again.id, &alice(), code, &state),
        )
        .await
        .expect("it waited for the client")
        .unwrap();
        assert_eq!(failed.state, api::GoogleLoginState::Failed);
        assert!(fake.revoked.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_code_waits_its_turn_a_while_and_a_revocation_until_it_is_done() {
        let (logins, fake, _policy) = logins_waiting(std::time::Duration::from_millis(100)).await;
        // Kept alone too long by a revocation: the code is not traded.
        let alone = logins.project_lock(CLIENT_ID).write_owned().await;
        let started = start(&logins, "google").await;
        let failed = hand_over(&logins, &fake, &started).await;
        assert_eq!(failed.state, api::GoogleLoginState::Failed);
        assert!(
            failed.reason.as_deref().unwrap().contains("busy too long"),
            "{failed:?}"
        );
        assert!(fake.calls.lock().unwrap().is_empty());
        drop(alone);
        // A token given with no refresh token waits, past that, for another sign-in under
        // way to be done, and is then revoked.
        let other = logins.project_lock(CLIENT_ID).read_owned().await;
        *fake.answer.lock().unwrap() = Answer::NoRefresh;
        let started = start(&logins, "google").await;
        let (code, state) = consent(&fake, &started);
        let failed = {
            let logins = logins.clone();
            let id = started.id.clone();
            tokio::spawn(async move { logins.code(&id, &alice(), code, &state).await })
        };
        logins.before_revoking.notified().await;
        // Longer than a code waits for its turn.
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(fake.revoked.lock().unwrap().is_empty());
        drop(other);
        let failed = failed.await.unwrap().unwrap();
        assert_eq!(failed.state, api::GoogleLoginState::Failed);
        // The second code: the first one never got its turn.
        assert_eq!(*fake.revoked.lock().unwrap(), ["ya29.4/code-2"]);
    }

    #[tokio::test]
    async fn the_client_is_looked_at_once_it_is_the_sign_ins_turn() {
        let (logins, fake, policy) = logins().await;
        // The client becomes another while the sign-in waits its turn: its secret is not
        // read, and nothing is traded.
        let alone = logins.project_lock(CLIENT_ID).write_owned().await;
        let waiting = start(&logins, "google").await;
        let (code, state) = consent(&fake, &waiting);
        let failed = {
            let logins = logins.clone();
            let id = waiting.id.clone();
            tokio::spawn(async move { logins.code(&id, &alice(), code, &state).await })
        };
        // It has taken the code and waits for the client.
        while logins.view(&waiting.id, &alice()).unwrap().state != api::GoogleLoginState::Exchanging
        {
            tokio::task::yield_now().await;
        }
        replace_client(&policy);
        drop(alone);
        let failed = failed.await.unwrap().unwrap();
        assert_eq!(failed.state, api::GoogleLoginState::Failed);
        assert!(
            failed
                .reason
                .as_deref()
                .unwrap()
                .contains("is gone, or is another client now"),
            "{failed:?}"
        );
        assert!(fake.calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_sign_in_through_a_client_changed_meanwhile_is_not_stored() {
        // The client becomes another while Google answers.
        let (logins, fake, policy) = logins().await;
        let traded = start(&logins, "google").await;
        let during = policy.clone();
        *fake.during_exchange.lock().unwrap() = Some(Box::new(move || replace_client(&during)));
        let failed = hand_over(&logins, &fake, &traded).await;
        assert_eq!(failed.state, api::GoogleLoginState::Failed);
        assert!(
            failed
                .reason
                .as_deref()
                .unwrap()
                .contains("user:alice/google-login is gone, or is another client now"),
            "{failed:?}"
        );
        let secret: SecretRef = "user:alice/google".parse().unwrap();
        assert!(crate::secrets::spec(&read(&policy), &secret).is_err());
    }

    #[tokio::test]
    async fn a_code_handed_over_twice_at_once_is_traded_once() {
        let (logins, fake, _policy) = logins().await;
        let started = start(&logins, "google").await;
        let (code, state) = consent(&fake, &started);
        // The first is held while Google answers it; the second comes meanwhile.
        let held = gate(&fake, &code);
        let first = {
            let logins = logins.clone();
            let (id, code, state) = (started.id.clone(), code.clone(), state.clone());
            tokio::spawn(async move { logins.code(&id, &alice(), code, &state).await })
        };
        held.started.notified().await;
        let second = logins
            .code(&started.id, &alice(), code.clone(), &state)
            .await;
        held.release.notify_one();
        let first = first.await.unwrap();
        let (done, refused) = match (first, second) {
            (Ok(done), Err(refused)) | (Err(refused), Ok(done)) => (done, refused),
            other => panic!("{other:?}"),
        };
        assert_eq!(done.state, api::GoogleLoginState::Done);
        assert!(matches!(refused, CodeError::NotWaiting), "{refused}");
        let traded = fake
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|call| call["grant_type"] == "authorization_code")
            .count();
        assert_eq!(traded, 1);
    }

    #[tokio::test]
    async fn what_google_refuses_and_who_it_does_not_vouch_for_are_said() {
        let (logins, fake, _policy) = logins().await;
        *fake.answer.lock().unwrap() = Answer::Refuse;
        let started = start(&logins, "google").await;
        let failed = hand_over(&logins, &fake, &started).await;
        assert_eq!(failed.state, api::GoogleLoginState::Failed);
        assert_eq!(
            failed.reason.as_deref(),
            Some("the code could not be traded for tokens: Google said invalid_grant: Bad Request")
        );

        *fake.answer.lock().unwrap() = Answer::OtherAudience;
        let started = start(&logins, "google").await;
        let failed = hand_over(&logins, &fake, &started).await;
        assert_eq!(
            failed.reason.as_deref(),
            Some("Google did not say who signed in: the ID token is for another client")
        );
        assert!(fake.revoked.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_code_goes_only_to_the_client_it_is_for() {
        let (logins, fake, policy) = logins().await;
        let started = start(&logins, "google").await;
        // The client's definition changes to another client meanwhile.
        let mut definitions = definitions();
        let spec = definitions
            .secrets
            .get_mut(&Principal::User(alice()))
            .unwrap()
            .get_mut(&SecretName::new("google-login").unwrap())
            .unwrap();
        spec.kind = SecretKind::GoogleOauthClient(GoogleOauthClient {
            client_id: "5678-efgh.apps.googleusercontent.com".into(),
        });
        let store = read(&policy).store().clone();
        *write(&policy) =
            crate::state::PersistentPolicy::new(definitions.policy().unwrap(), definitions, store);
        let failed = hand_over(&logins, &fake, &started).await;
        assert_eq!(failed.state, api::GoogleLoginState::Failed);
        assert!(
            failed
                .reason
                .as_deref()
                .unwrap()
                .contains("user:alice/google-login is gone, or is another client now"),
            "{failed:?}"
        );
        assert!(fake.calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_sign_in_never_destroys_another_secret_of_that_name() {
        let (logins, fake, policy) = logins().await;
        let secret: SecretRef = "user:alice/google".parse().unwrap();
        let started = start(&logins, "google").await;
        // Her token takes the name while she signs in.
        let (nonce, sealed) = crate::secrets::test_vault().seal(&secret, "token");
        write(&policy)
            .put_owned_secret(OwnedSecret {
                owner: secret.owner.clone(),
                name: secret.name.clone(),
                spec: SecretSpec {
                    kind: SecretKind::Opaque,
                    source: SecretSource::Stored { nonce, sealed },
                    description: String::new(),
                    readable: false,
                },
                updated_at: Timestamp::now(),
                updated_by: alice(),
            })
            .unwrap();
        let failed = hand_over(&logins, &fake, &started).await;
        assert_eq!(failed.state, api::GoogleLoginState::Failed);
        assert!(
            failed
                .reason
                .as_deref()
                .unwrap()
                .contains("is a opaque already"),
            "{failed:?}"
        );
        let policy = read(&policy);
        let spec = crate::secrets::spec(&policy, &secret).unwrap();
        assert_eq!(spec.kind, SecretKind::Opaque);
    }

    #[tokio::test]
    async fn waiting_sign_ins_are_few_and_expire() {
        let (logins, _fake, _policy) = logins().await;
        let first = start(&logins, "google").await;
        for _ in 1..MAX_WAITING {
            start(&logins, "google").await;
        }
        let error = logins
            .start(
                alice(),
                "user:alice/google-login".parse().unwrap(),
                client(),
                SecretName::new("google").unwrap(),
                scopes_to_ask(&[]).unwrap(),
                REDIRECT.into(),
            )
            .await
            .unwrap_err();
        assert!(matches!(error, LoginError::TooMany { .. }), "{error}");
        // One that waited too long is forgotten, and makes room.
        logins.lock().get_mut(&first.id).unwrap().view.expires_at =
            Timestamp::now() - SignedDuration::from_secs(1);
        assert_eq!(logins.view(&first.id, &alice()), None);
        start(&logins, "google").await;
    }

    #[test]
    fn only_loopback_redirects_are_taken() {
        for good in [
            "http://127.0.0.1:8123/callback",
            "http://127.0.0.1:1/",
            "http://[::1]:65535/a/b",
        ] {
            assert_eq!(check_redirect_uri(good), Ok(()), "{good}");
        }
        for bad in [
            "https://127.0.0.1:8123/",
            "http://localhost:8123/",
            "http://127.0.0.1/",
            "http://127.0.0.1:8123",
            "http://127.0.0.1:0/",
            "http://127.0.0.1:65536/",
            "http://127.0.0.1:+80/",
            "http://127.0.0.1:8123/?x=1",
            "http://127.0.0.1:8123/#x",
            "http://127.0.0.1:8123/a b",
            "http://127.0.0.1.evil.example:80/",
            "http://127.0.0.1:80@evil.example/",
        ] {
            assert!(check_redirect_uri(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn scopes_are_asked_for_written_out_and_said_back_short() {
        assert_eq!(
            scopes_to_ask(&[
                "gmail.readonly".into(),
                " https://mail.google.com/ ".into(),
                "email".into(),
                "https://www.googleapis.com/auth/gmail.readonly".into(),
            ])
            .unwrap(),
            [
                "openid",
                "email",
                "https://www.googleapis.com/auth/gmail.readonly",
                "https://mail.google.com/",
            ]
        );
        for bad in [
            "",
            "gmail readonly",
            "http://example.com/x",
            "https://",
            "a/b",
        ] {
            assert!(scopes_to_ask(&[bad.into()]).is_err(), "{bad:?}");
        }
        let asked = scopes_to_ask(&["gmail.readonly".into(), "profile".into()]).unwrap();
        let answer = "openid https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/userinfo.profile";
        assert_eq!(
            granted(Some(answer), &asked),
            ["openid", "userinfo.email", "userinfo.profile"]
        );
        assert_eq!(missing(&asked, Some(answer)), ["gmail.readonly"]);
        assert!(missing(&asked, None).is_empty());
        assert_eq!(
            granted(None, &asked),
            [
                "gmail.readonly",
                "openid",
                "userinfo.email",
                "userinfo.profile"
            ]
        );
    }

    #[test]
    fn an_id_token_must_be_googles_and_for_the_client() {
        let token = |claims: Value| id_token(claims);
        let good = identity(
            &token(json!({ "iss": "accounts.google.com", "aud": CLIENT_ID, "sub": "1078" })),
            CLIENT_ID,
        )
        .unwrap();
        assert_eq!((good.sub.as_str(), good.email), ("1078", None));
        let several = identity(
            &token(json!({
                "iss": "https://accounts.google.com", "aud": ["x", CLIENT_ID], "sub": "1078",
                "email": "alice@example.com",
            })),
            CLIENT_ID,
        )
        .unwrap();
        assert_eq!(several.email.as_deref(), Some("alice@example.com"));
        for (claims, why) in [
            (
                json!({ "iss": "https://evil.example", "aud": CLIENT_ID, "sub": "1" }),
                "not Google",
            ),
            (
                json!({ "iss": "accounts.google.com", "aud": "other", "sub": "1" }),
                "another client",
            ),
            (
                json!({ "iss": "accounts.google.com", "aud": CLIENT_ID, "sub": "" }),
                "names nobody",
            ),
            (
                json!({ "iss": "accounts.google.com", "aud": CLIENT_ID }),
                "claims",
            ),
        ] {
            let error = identity(&token(claims), CLIENT_ID).err().unwrap();
            assert!(error.contains(why), "{error}");
        }
        assert!(identity("not-a-jwt", CLIENT_ID).is_err());
    }
}
