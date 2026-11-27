//! People signing in to PagerDuty through a `pagerduty-app`: the authorization code flow with
//! PKCE, as Google's sign-in is, PagerDuty sending the browser back to the App's
//! `redirect_uri`.
//!
//! ProxyBox starts the sign-in and keeps its `state` and PKCE verifier; the CLI opens the
//! authorization URL and hands back the code PagerDuty redirects with; ProxyBox trades it for
//! tokens with the client secret and stores the refresh token as the person's
//! `pagerduty-user` secret. The refresh token never passes through the CLI.
//!
//! Unlike Google, PagerDuty ends no other sign-in when one is replaced, and has nothing to
//! revoke: a person may sign in through an App as often as they like, under one name or
//! several.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use jiff::{SignedDuration, Timestamp};
use mondenkind_api as api;
use mondenkind_core::{Principal, SecretName, SecretRef, UserId};
use mondenkind_store::pagerduty::{PagerdutyApp, PagerdutyUser};
use mondenkind_store::{OwnedSecret, SecretKind, SecretSource, SecretSpec};
use serde::Deserialize;
use tracing::{info, warn};

use crate::oauth::{Audience, Pkce, id_token_claims, random_token};
use crate::pagerduty::{AUTHORIZATION_URL, Pagerduty};
use crate::secrets::Secret;
use crate::state::{PersistentPolicy, SharedPolicy, read, write};

/// The name a sign-in is stored under when none is given: the one `builtin:pagerduty` uses.
pub const DEFAULT_NAME: &str = "pagerduty";
/// Sign-ins one person may have waiting at once.
const MAX_WAITING: usize = 3;
/// How long a sign-in waits for its code. PagerDuty's codes last 30 seconds once given, but
/// the person is at the browser, signing in, until then.
const WAIT_FOR_CODE: SignedDuration = SignedDuration::from_mins(10);
/// How long a finished sign-in can still be looked at.
const KEEP_FINISHED: SignedDuration = SignedDuration::from_mins(10);
/// What every sign-in asks for besides, to know who signed in.
const OPENID: &str = "openid";
/// Who issues PagerDuty's ID tokens, as their `iss` says, compared whole: the issuer the
/// discovery document of the token endpoint ProxyBox calls names
/// (`https://identity.pagerduty.com/global/oauth/anonymous/.well-known/openid-configuration`),
/// although tokens are made on identity.pagerduty.com. That endpoint serves accounts of both
/// regions; the region is told by `aud`.
const ISSUER: &str = "https://app.pagerduty.com/global/oauth/anonymous";

/// The sign-ins under way and just finished.
pub struct Logins {
    policy: SharedPolicy,
    pagerduty: Arc<Pagerduty>,
    logins: Mutex<HashMap<String, Login>>,
}

impl std::fmt::Debug for Logins {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Logins").finish_non_exhaustive()
    }
}

struct Login {
    by: UserId,
    view: api::PagerdutyLogin,
    finished_at: Option<Timestamp>,
    /// What the code is traded with; taken out with the one code a sign-in accepts.
    pending: Option<Pending>,
}

/// What a sign-in waiting for its code keeps for trading it.
struct Pending {
    app_ref: SecretRef,
    app: PagerdutyApp,
    state: String,
    verifier: Secret,
    /// The scopes asked for, `openid` aside.
    asked: Vec<String>,
}

/// Why a sign-in could not start.
#[derive(Debug, thiserror::Error)]
pub enum LoginError {
    #[error("{by} has {MAX_WAITING} sign-ins waiting already; finish or let one expire")]
    TooMany { by: UserId },
    #[error(
        "{0} has no redirect_uri: write there the redirect URL registered with the App on PagerDuty"
    )]
    NoRedirect(SecretRef),
}

/// Why a code is not taken.
#[derive(Debug, thiserror::Error)]
pub enum CodeError {
    #[error("{by} started no sign-in {id}, or it finished long ago")]
    Unknown { by: UserId, id: String },
    #[error("the sign-in took its code already, or stopped waiting for it; sign in again")]
    NotWaiting,
    #[error("the state is not the sign-in's: this answer from PagerDuty is not for it")]
    State,
}

/// What a sign-in that went through gives the person to know.
struct Done {
    user: PagerdutyUser,
    /// The scopes asked for and not allowed.
    missing: Vec<String>,
}

impl Logins {
    pub fn new(policy: SharedPolicy, pagerduty: Arc<Pagerduty>) -> Self {
        Self {
            policy,
            pagerduty,
            logins: Mutex::new(HashMap::new()),
        }
    }

    /// What makes the tokens of the sign-ins.
    pub fn pagerduty(&self) -> &Arc<Pagerduty> {
        &self.pagerduty
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, Login>> {
        self.logins.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Starts `by` signing in through `app` (the secret `app_ref`), asking for `scopes` (from
    /// [`scopes_to_ask`]), PagerDuty to send them back to the App's `redirect_uri`, and the
    /// sign-in to be stored as their secret `name`. Checking that they may use the App is the
    /// caller's.
    pub fn start(
        &self,
        by: UserId,
        app_ref: SecretRef,
        app: PagerdutyApp,
        name: SecretName,
        scopes: Vec<String>,
    ) -> Result<api::PagerdutyLogin, LoginError> {
        let redirect_uri = app
            .redirect_uri
            .clone()
            .ok_or_else(|| LoginError::NoRedirect(app_ref.clone()))?;
        let now = Timestamp::now();
        let mut logins = self.lock();
        prune(&mut logins, now);
        let waiting = logins
            .values()
            .filter(|l| l.by == by && l.view.state == api::PagerdutyLoginState::Waiting)
            .count();
        if waiting >= MAX_WAITING {
            return Err(LoginError::TooMany { by });
        }
        let id = uuid::Uuid::new_v4().simple().to_string();
        let state = random_token();
        let Pkce {
            verifier,
            challenge,
        } = Pkce::new();
        let scope = std::iter::once(OPENID)
            .chain(scopes.iter().map(String::as_str))
            .collect::<Vec<_>>()
            .join(" ");
        let authorization_url = format!(
            "{AUTHORIZATION_URL}?{}",
            form_urlencoded::Serializer::new(String::new())
                .extend_pairs([
                    ("client_id", app.client_id.as_str()),
                    ("redirect_uri", &redirect_uri),
                    ("response_type", "code"),
                    ("scope", &scope),
                    ("state", &state),
                    ("code_challenge", &challenge),
                    ("code_challenge_method", "S256"),
                ])
                .finish()
        );
        let secret = SecretRef::new(Principal::User(by.clone()), name);
        let view = api::PagerdutyLogin {
            id: id.clone(),
            state: api::PagerdutyLoginState::Waiting,
            authorization_url,
            redirect_uri,
            expires_at: now + WAIT_FOR_CODE,
            secret: secret.to_string(),
            account: None,
            scopes: Vec::new(),
            missing: Vec::new(),
            reason: None,
        };
        info!(%by, app = %app_ref, %secret, sign_in = %id, %scope, "PagerDuty sign-in started");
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
                    verifier,
                    asked: scopes,
                }),
            },
        );
        Ok(view)
    }

    /// The sign-in `id`, if `by` started it.
    pub fn view(&self, id: &str, by: &UserId) -> Option<api::PagerdutyLogin> {
        let mut logins = self.lock();
        prune(&mut logins, Timestamp::now());
        logins
            .get(id)
            .filter(|login| login.by == *by)
            .map(|login| login.view.clone())
    }

    /// Takes the code PagerDuty sent `by` back with, for their sign-in `id`, if `state` is
    /// the sign-in's and it is still waiting; a sign-in takes one code, and stops waiting
    /// with it. Trades the code for tokens and stores the sign-in, which goes on to the end
    /// should the caller go away meanwhile; says what came of it.
    pub async fn code(
        self: &Arc<Self>,
        id: &str,
        by: &UserId,
        code: String,
        state: &str,
    ) -> Result<api::PagerdutyLogin, CodeError> {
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
            if login.view.state != api::PagerdutyLoginState::Waiting {
                return Err(CodeError::NotWaiting);
            }
            let pending = login.pending.as_ref().expect("a waiting sign-in keeps it");
            if pending.state != state {
                warn!(%by, sign_in = %id, "a PagerDuty sign-in was handed a state that is not its own");
                return Err(CodeError::State);
            }
            login.view.state = api::PagerdutyLoginState::Exchanging;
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
    ) -> api::PagerdutyLogin {
        let mut logins = self.lock();
        let Some(login) = logins.get_mut(id) else {
            unreachable!("a sign-in being finished is not pruned");
        };
        login.finished_at = Some(Timestamp::now());
        match outcome {
            Ok(Done { user, missing }) => {
                info!(%secret, account = user.who(), "PagerDuty sign-in stored");
                login.view.state = api::PagerdutyLoginState::Done;
                login.view.account = Some(user.who());
                login.view.scopes = user.scopes;
                login.view.missing = missing;
            }
            Err(reason) => {
                info!(%secret, %reason, "PagerDuty sign-in failed");
                login.view.state = api::PagerdutyLoginState::Failed;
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
        let app = &pending.app;
        // The App as it is now.
        let client_secret = app_secret(&self.policy, &pending.app_ref, app)
            .map_err(|reason| format!("{reason}; sign in again"))?;
        let asked_at = Timestamp::now();
        let tokens = self
            .pagerduty
            .exchange_code(app, &client_secret, code, &pending.verifier, redirect_uri)
            .await
            .map_err(|error| format!("the code could not be traded for tokens: {error}"))?;
        // Who signed in, from the ID token the token endpoint gave over TLS: no signature to
        // check, only that it is PagerDuty's, for this App and of its account.
        let identity = tokens
            .id_token
            .as_deref()
            .ok_or_else(|| "PagerDuty's answer holds no ID token".to_owned())
            .and_then(|token| identity(token, app))
            .map_err(|reason| format!("PagerDuty did not say who signed in: {reason}"))?;
        let expires_at = tokens.expires_at(asked_at);
        let Some(refresh) = tokens.refresh_token else {
            // Nothing to revoke it with: the access token lapses within the day.
            return Err(
                "PagerDuty gave no refresh token, and ProxyBox keeps only sign-ins it can renew; sign in again"
                    .to_owned(),
            );
        };
        let granted = granted(tokens.scope.as_deref(), &pending.asked);
        let missing = match tokens.scope.as_deref() {
            Some(scope) => crate::pagerduty::missing(&pending.asked, Some(scope)),
            None => Vec::new(),
        };
        let Some(vault) = crate::secrets::vault() else {
            return Err(
                "ProxyBox keeps no owners' secrets ([secrets] key_file is not configured)"
                    .to_owned(),
            );
        };
        let Principal::User(by) = &secret.owner else {
            unreachable!("a sign-in is stored for the person");
        };
        let user = PagerdutyUser {
            app: pending.app_ref.clone(),
            client_id: app.client_id.clone(),
            subdomain: app.subdomain.clone(),
            region: app.region,
            account_id: identity.account_id,
            user_id: identity.user_id,
            sub: identity.sub,
            scopes: granted,
        };
        let (nonce, sealed) = vault.seal(secret, refresh.expose());
        let owned = OwnedSecret {
            owner: secret.owner.clone(),
            name: secret.name.clone(),
            spec: SecretSpec {
                kind: SecretKind::PagerdutyUser(user.clone()),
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
        // The App may have gone, or become another, while PagerDuty was asked: a sign-in
        // through it would serve nothing.
        if app_source(&policy, &pending.app_ref, app).is_none() {
            return Err(format!(
                "{} is gone, or is another App now; sign in again",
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
        // The access token the sign-in came with serves first. Kept under the lock that stored
        // the sign-in, so that removing it, which takes the lock, never comes between the two
        // and leaves the token kept.
        self.pagerduty
            .seed(secret, &user, nonce, tokens.access_token, expires_at);
        drop(policy);
        Ok(Done { user, missing })
    }
}

/// The client secret of `app`, the secret `app_ref`, while `app_ref` is still that App: one
/// stored over it with another client never gets a code meant for this one.
fn app_secret(
    policy: &SharedPolicy,
    app_ref: &SecretRef,
    app: &PagerdutyApp,
) -> Result<Secret, String> {
    let source = app_source(&read(policy), app_ref, app)
        .ok_or_else(|| format!("{app_ref} is gone, or is another App now"))?;
    crate::secrets::read_source(app_ref, &source).map_err(|e| e.to_string())
}

/// Where the client secret of `app` is kept, while `app_ref` is still that App.
fn app_source(
    policy: &PersistentPolicy,
    app_ref: &SecretRef,
    app: &PagerdutyApp,
) -> Option<SecretSource> {
    policy
        .definitions()
        .secret(&app_ref.owner, &app_ref.name)
        .and_then(|spec| match &spec.kind {
            SecretKind::PagerdutyApp(now) if now == app => Some(spec.source.clone()),
            _ => None,
        })
}

/// The kind of the secret already at `secret` when it is no PagerDuty sign-in, which a
/// sign-in would destroy; a sign-in replaces only a sign-in.
pub fn other_secret_at(policy: &PersistentPolicy, secret: &SecretRef) -> Option<&'static str> {
    policy
        .definitions()
        .secret(&secret.owner, &secret.name)
        .map(|spec| &spec.kind)
        .filter(|kind| !matches!(kind, SecretKind::PagerdutyUser(_)))
        .map(SecretKind::name)
}

/// Why a sign-in is not stored at `secret`, which holds a `kind` already.
pub fn taken(secret: &SecretRef, kind: &str) -> String {
    format!(
        "{secret} is a {kind} already; sign in under another name (--name), or remove it first (mondenkind user secret rm {})",
        secret.name
    )
}

/// The scopes a sign-in through `app` asks for, `openid` aside: `requested`, each one of the
/// App's, or all the App's when none is; with `readonly`, only those that read (`….read`).
/// Refused before anyone is sent to PagerDuty.
pub fn scopes_to_ask(
    app: &PagerdutyApp,
    requested: &[String],
    readonly: bool,
) -> Result<Vec<String>, String> {
    let reads = |scope: &str| scope.ends_with(".read");
    if requested.is_empty() {
        let scopes: Vec<String> = app
            .scopes
            .iter()
            .filter(|scope| !readonly || reads(scope))
            .cloned()
            .collect();
        if scopes.is_empty() {
            return Err(format!(
                "the App has no scope that only reads (….read): it has {}",
                app.scopes.join(", ")
            ));
        }
        return Ok(scopes);
    }
    let mut scopes: Vec<String> = Vec::new();
    for scope in requested.iter().map(|s| s.trim()) {
        if !app.scopes.iter().any(|allowed| allowed == scope) {
            return Err(format!(
                "scope {scope:?} is not among the App's scopes ({}); a sign-in asks for no more than the App was given",
                app.scopes.join(", ")
            ));
        }
        if readonly && !reads(scope) {
            return Err(format!(
                "scope {scope} does not only read (….read), and readonly asks for nothing else; leave it out, or sign in without readonly"
            ));
        }
        if !scopes.iter().any(|known| known == scope) {
            scopes.push(scope.to_owned());
        }
    }
    Ok(scopes)
}

/// The scopes PagerDuty allowed, from the answer's `scope`, `openid` and an account scope
/// (`as_account-…`) aside; what was asked for when the answer does not say, as OAuth then
/// means.
fn granted(scope: Option<&str>, asked: &[String]) -> Vec<String> {
    match scope {
        Some(scope) => scope
            .split_ascii_whitespace()
            .filter(|scope| !proxyboxs_own(scope))
            .map(str::to_owned)
            .collect(),
        None => asked.to_vec(),
    }
}

/// Whether `scope` is one ProxyBox asks for by itself, `openid` or an account scope
/// (`as_account-…`), and no permission a sign-in is asked for with (`--scope`).
pub(crate) fn proxyboxs_own(scope: &str) -> bool {
    scope == OPENID || scope.starts_with("as_account-")
}

/// Who an ID token says signed in.
struct Identity {
    sub: String,
    account_id: String,
    user_id: String,
}

/// Who signed in, from an ID token the token endpoint gave: it must be PagerDuty's (`iss`),
/// for the App (`aud` holds its client ID), of the App's account (`subdomain`), in the App's
/// region (`aud` holds the region's API).
fn identity(id_token: &str, app: &PagerdutyApp) -> Result<Identity, String> {
    #[derive(Deserialize)]
    struct Claims {
        iss: String,
        aud: Audience,
        #[serde(default)]
        sub: String,
        #[serde(default)]
        subdomain: String,
        #[serde(default)]
        account_id: String,
        #[serde(default)]
        user_id: String,
    }
    let claims: Claims = id_token_claims(id_token)?;
    if claims.iss != ISSUER {
        return Err(format!(
            "the ID token is from {:?}, not PagerDuty ({ISSUER})",
            claims.iss
        ));
    }
    if !claims.aud.contains(&app.client_id) {
        return Err("the ID token is for another client".to_owned());
    }
    if claims.subdomain != app.subdomain {
        return Err(format!(
            "the sign-in is of the account {:?}, not the App's {}; sign in to {}.pagerduty.com",
            claims.subdomain, app.subdomain, app.subdomain
        ));
    }
    if !claims.aud.contains(&app.region.api_url()) {
        return Err(format!(
            "the sign-in is of an account outside the App's region ({}: {})",
            app.region,
            app.region.api_url()
        ));
    }
    for (name, value) in [
        ("sub", &claims.sub),
        ("account_id", &claims.account_id),
        ("user_id", &claims.user_id),
    ] {
        if value.trim().is_empty() {
            return Err(format!("the ID token has no {name}"));
        }
    }
    Ok(Identity {
        sub: claims.sub,
        account_id: claims.account_id,
        user_id: claims.user_id,
    })
}

/// Forgets sign-ins finished long enough ago, and those that waited too long for a code.
fn prune(logins: &mut HashMap<String, Login>, now: Timestamp) {
    logins.retain(|_, login| match login.finished_at {
        Some(at) => now.duration_since(at) < KEEP_FINISHED,
        None => {
            login.view.state != api::PagerdutyLoginState::Waiting || now < login.view.expires_at
        }
    });
}

#[cfg(test)]
pub(crate) mod tests {
    use mondenkind_store::Definitions;
    use serde_json::json;

    use super::*;
    use crate::pagerduty::tests::{
        Answer, CLIENT_ID, Fake, REDIRECT, alice, app, app_ref, fake_pagerduty, id_token,
        signed_in, stored_value, test_pagerduty,
    };

    async fn logins() -> (Arc<Logins>, Arc<Fake>, SharedPolicy) {
        crate::secrets::test_vault();
        let (fake, base) = fake_pagerduty().await;
        let policy = signed_in(Definitions::default());
        let pagerduty = Arc::new(test_pagerduty(base));
        (
            Arc::new(Logins::new(policy.clone(), pagerduty)),
            fake,
            policy,
        )
    }

    /// Starts alice signing in as `name`, asking for `scopes`; for all the App's, when none.
    fn start(logins: &Logins, name: &str, scopes: &[&str]) -> api::PagerdutyLogin {
        let requested: Vec<String> = scopes.iter().map(|s| (*s).to_owned()).collect();
        logins
            .start(
                alice(),
                app_ref(),
                app(),
                SecretName::new(name).unwrap(),
                scopes_to_ask(&app(), &requested, false).unwrap(),
            )
            .unwrap()
    }

    /// The query of the authorization URL.
    fn query(login: &api::PagerdutyLogin) -> HashMap<String, String> {
        let (base, query) = login.authorization_url.split_once('?').unwrap();
        assert_eq!(base, AUTHORIZATION_URL);
        form_urlencoded::parse(query.as_bytes())
            .into_owned()
            .collect()
    }

    /// Has the fake PagerDuty send the person back with a code for `login`; the code and
    /// the state it came with.
    pub(crate) fn consent(fake: &Fake, login: &api::PagerdutyLogin) -> (String, String) {
        let query = query(login);
        let code = {
            let mut codes = fake.codes.lock().unwrap();
            *codes += 1;
            format!("pd-code-{codes}")
        };
        fake.challenges.lock().unwrap().insert(
            code.clone(),
            (query["code_challenge"].clone(), query["scope"].clone()),
        );
        (code, query["state"].clone())
    }

    async fn hand_over(
        logins: &Arc<Logins>,
        fake: &Fake,
        login: &api::PagerdutyLogin,
    ) -> api::PagerdutyLogin {
        let (code, state) = consent(fake, login);
        logins
            .code(&login.id, &alice(), code, &state)
            .await
            .unwrap()
    }

    fn stored(policy: &SharedPolicy, secret: &str) -> Option<(PagerdutyUser, String)> {
        let policy = read(policy);
        let secret: SecretRef = secret.parse().unwrap();
        let spec = crate::secrets::spec(&policy, &secret).ok()?;
        let SecretKind::PagerdutyUser(user) = &spec.kind else {
            panic!("{:?}", spec.kind);
        };
        Some((user.clone(), spec.description.clone()))
    }

    #[tokio::test]
    async fn a_sign_in_is_stored_as_the_persons_refresh_token() {
        let (logins, fake, policy) = logins().await;
        let started = start(&logins, "pd", &["incidents.read", "services.read"]);
        assert_eq!(started.state, api::PagerdutyLoginState::Waiting);
        assert_eq!(started.secret, "user:alice/pd");
        assert_eq!(started.redirect_uri, REDIRECT);
        let query = query(&started);
        assert_eq!(query["client_id"], CLIENT_ID);
        assert_eq!(query["redirect_uri"], REDIRECT);
        assert_eq!(query["response_type"], "code");
        assert_eq!(query["scope"], "openid incidents.read services.read");
        assert_eq!(query["code_challenge_method"], "S256");
        assert_eq!(query["state"].len(), 43);
        assert!(!query.contains_key("client_secret"));
        // Only who started it sees it.
        assert_eq!(logins.view(&started.id, &UserId::new("bob").unwrap()), None);

        // PagerDuty leaves one out.
        *fake.left_out.lock().unwrap() = vec!["services.read".to_owned()];
        let (code, state) = consent(&fake, &started);
        // A code with a state that is not the sign-in's is not taken; the sign-in waits on.
        assert!(matches!(
            logins
                .code(&started.id, &alice(), code.clone(), "forged")
                .await,
            Err(CodeError::State)
        ));
        assert!(fake.calls.lock().unwrap().is_empty());
        assert!(stored(&policy, "user:alice/pd").is_none());
        let done = logins
            .code(&started.id, &alice(), code.clone(), &state)
            .await
            .unwrap();
        assert_eq!(done.state, api::PagerdutyLoginState::Done, "{done:?}");
        assert_eq!(done.account.as_deref(), Some("alice@example.com on acme"));
        assert_eq!(done.scopes, ["incidents.read"]);
        assert_eq!(done.missing, ["services.read"]);
        assert_eq!(logins.view(&started.id, &alice()), Some(done.clone()));
        // Nothing of the tokens is in what the person sees.
        let shown = serde_json::to_string(&done).unwrap();
        assert!(
            !shown.contains("pd-refresh") && !shown.contains("pd-user"),
            "{shown}"
        );
        // One code a sign-in.
        assert!(matches!(
            logins.code(&started.id, &alice(), code, &state).await,
            Err(CodeError::NotWaiting)
        ));
        // Traded with the client secret, the verifier and the same redirect_uri.
        let calls = fake.calls_of("authorization_code");
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0]["client_id"], CLIENT_ID);
        assert_eq!(
            calls[0]["client_secret"],
            crate::pagerduty::tests::CLIENT_SECRET
        );
        assert_eq!(calls[0]["redirect_uri"], REDIRECT);

        let (user, description) = stored(&policy, "user:alice/pd").unwrap();
        assert_eq!(user.app, app_ref());
        assert_eq!(user.client_id, CLIENT_ID);
        assert_eq!(
            (user.subdomain.as_str(), user.region.name()),
            ("acme", "us")
        );
        assert_eq!(user.account_id, "P9JEHMK");
        assert_eq!(user.user_id, "P8OGMIK");
        assert_eq!(user.sub, "alice@example.com");
        assert_eq!(user.scopes, ["incidents.read"]);
        assert_eq!(description, "alice@example.com on acme");
        assert_eq!(
            stored_value(&policy, &"user:alice/pd".parse().unwrap()),
            "pd-refresh-pd-code-1"
        );
        // The access token it came with serves first.
        let token = logins
            .pagerduty()
            .user_token(&policy, &"user:alice/pd".parse().unwrap(), &user)
            .await
            .unwrap();
        assert_eq!(token.token.expose(), "pd-user-pd-code-1");
        assert!(fake.calls_of("refresh_token").is_empty());

        // Signing in again under the name replaces the sign-in; a second name is a second.
        *fake.left_out.lock().unwrap() = Vec::new();
        let again = hand_over(&logins, &fake, &start(&logins, "pd", &[])).await;
        assert_eq!(again.state, api::PagerdutyLoginState::Done, "{again:?}");
        assert_eq!(
            again.scopes,
            ["incidents.read", "services.read", "incidents.write"]
        );
        let other = hand_over(&logins, &fake, &start(&logins, "pd-too", &[])).await;
        assert_eq!(other.state, api::PagerdutyLoginState::Done, "{other:?}");
        assert!(stored(&policy, "user:alice/pd").is_some());
    }

    #[tokio::test]
    async fn what_pagerduty_does_not_vouch_for_is_not_stored() {
        let (logins, fake, policy) = logins().await;
        for (answer, says) in [
            (
                Answer::OtherSubdomain,
                "of the account \"other\", not the App's acme",
            ),
            (Answer::OtherRegion, "outside the App's region (us"),
            (Answer::OtherAudience, "for another client"),
            (Answer::NoIdToken, "holds no ID token"),
            (Answer::NoRefresh, "gave no refresh token"),
            (Answer::EmptyRefresh, "gave no refresh token"),
            (Answer::Refuse, "PagerDuty said invalid_grant"),
        ] {
            *fake.answer.lock().unwrap() = answer;
            let failed = hand_over(&logins, &fake, &start(&logins, "pagerduty-new", &[])).await;
            assert_eq!(failed.state, api::PagerdutyLoginState::Failed, "{answer:?}");
            let reason = failed.reason.unwrap();
            assert!(reason.contains(says), "{answer:?}: {reason}");
            assert!(
                stored(&policy, "user:alice/pagerduty-new").is_none(),
                "{answer:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_sign_in_without_a_refresh_token_leaves_the_one_kept() {
        let (logins, fake, policy) = logins().await;
        for answer in [Answer::EmptyRefresh, Answer::NoRefresh] {
            *fake.answer.lock().unwrap() = answer;
            // Signing in again under the name alice's sign-in is kept as.
            let failed = hand_over(&logins, &fake, &start(&logins, "pagerduty", &[])).await;
            assert_eq!(failed.state, api::PagerdutyLoginState::Failed, "{answer:?}");
            assert!(
                failed
                    .reason
                    .as_deref()
                    .unwrap()
                    .contains("gave no refresh token"),
                "{failed:?}"
            );
            assert_eq!(
                stored_value(&policy, &crate::pagerduty::tests::secret()),
                "pd-refresh-0",
                "{answer:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_sign_in_through_an_app_changed_meanwhile_is_not_stored() {
        let (logins, fake, policy) = logins().await;
        let during = policy.clone();
        *fake.during_exchange.lock().unwrap() = Some(Box::new(move || {
            crate::pagerduty::tests::store(
                &during,
                &app_ref(),
                SecretKind::PagerdutyApp(PagerdutyApp {
                    client_id: "another-client".into(),
                    ..app()
                }),
                crate::pagerduty::tests::CLIENT_SECRET,
            );
        }));
        let failed = hand_over(&logins, &fake, &start(&logins, "pagerduty-new", &[])).await;
        assert_eq!(failed.state, api::PagerdutyLoginState::Failed);
        assert!(
            failed
                .reason
                .as_deref()
                .unwrap()
                .contains("is another App now"),
            "{failed:?}"
        );
        assert!(stored(&policy, "user:alice/pagerduty-new").is_none());
    }

    #[tokio::test]
    async fn a_sign_in_never_destroys_another_secret_of_that_name() {
        let (logins, fake, policy) = logins().await;
        let started = start(&logins, "token", &[]);
        crate::pagerduty::tests::store(
            &policy,
            &"user:alice/token".parse().unwrap(),
            SecretKind::Opaque,
            "mine",
        );
        let failed = hand_over(&logins, &fake, &started).await;
        assert_eq!(failed.state, api::PagerdutyLoginState::Failed);
        assert!(
            failed
                .reason
                .as_deref()
                .unwrap()
                .contains("is a opaque already"),
            "{failed:?}"
        );
        assert_eq!(
            stored_value(&policy, &"user:alice/token".parse().unwrap()),
            "mine"
        );
    }

    #[tokio::test]
    async fn waiting_sign_ins_are_few_and_expire_and_need_a_redirect() {
        let (logins, _fake, _policy) = logins().await;
        let first = start(&logins, "a", &[]);
        start(&logins, "b", &[]);
        start(&logins, "c", &[]);
        assert!(matches!(
            logins.start(
                alice(),
                app_ref(),
                app(),
                SecretName::new("d").unwrap(),
                vec![]
            ),
            Err(LoginError::TooMany { .. })
        ));
        logins.lock().get_mut(&first.id).unwrap().view.expires_at =
            Timestamp::now() - SignedDuration::from_secs(1);
        assert_eq!(logins.view(&first.id, &alice()), None);
        start(&logins, "d", &[]);
        let error = logins
            .start(
                UserId::new("bob").unwrap(),
                app_ref(),
                PagerdutyApp {
                    redirect_uri: None,
                    ..app()
                },
                SecretName::new("pagerduty").unwrap(),
                vec![],
            )
            .unwrap_err();
        assert!(matches!(error, LoginError::NoRedirect(_)));
    }

    #[test]
    fn scopes_are_the_apps_and_no_more() {
        let app = app();
        let asked = |requested: &[&str], readonly: bool| {
            scopes_to_ask(
                &app,
                &requested
                    .iter()
                    .map(|s| (*s).to_owned())
                    .collect::<Vec<_>>(),
                readonly,
            )
        };
        assert_eq!(
            asked(&[], false).unwrap(),
            ["incidents.read", "services.read", "incidents.write"]
        );
        assert_eq!(
            asked(&[], true).unwrap(),
            ["incidents.read", "services.read"]
        );
        assert_eq!(
            asked(&["services.read", " services.read"], false).unwrap(),
            ["services.read"]
        );
        let outside = asked(&["users.read"], false).unwrap_err();
        assert!(
            outside.contains("is not among the App's scopes"),
            "{outside}"
        );
        let writes = asked(&["incidents.write"], true).unwrap_err();
        assert!(writes.contains("does not only read"), "{writes}");
        let only_writes = PagerdutyApp {
            scopes: vec!["incidents.write".into()],
            ..app.clone()
        };
        assert!(scopes_to_ask(&only_writes, &[], true).is_err());
        assert_eq!(
            granted(Some("openid as_account-us.acme incidents.read"), &[]),
            ["incidents.read"]
        );
        assert_eq!(
            granted(None, &["incidents.read".to_owned()]),
            ["incidents.read"]
        );
    }

    #[test]
    fn an_id_token_must_be_pagerdutys_for_the_app_and_of_its_account_and_region() {
        let app = app();
        let token = |iss: &str, aud: serde_json::Value, subdomain: &str| {
            id_token(json!({
                "iss": iss, "aud": aud, "sub": "alice@example.com",
                "account_id": "P1", "user_id": "P2", "subdomain": subdomain,
            }))
        };
        let us = json!(["https://api.pagerduty.com", CLIENT_ID]);
        // As PagerDuty gives it, and as its discovery document names it.
        let good = identity(
            &token(
                "https://app.pagerduty.com/global/oauth/anonymous",
                us.clone(),
                "acme",
            ),
            &app,
        )
        .unwrap();
        assert_eq!(
            (
                good.sub.as_str(),
                good.account_id.as_str(),
                good.user_id.as_str()
            ),
            ("alice@example.com", "P1", "P2")
        );
        // The issuer whole, and nothing beside it: another path on its host, the host
        // tokens are made on, or anyone else.
        for iss in [
            "https://app.pagerduty.com/global/oauth/other",
            "https://app.pagerduty.com/global/oauth/anonymous/more",
            "https://app.pagerduty.com/global/oauth/anonymous/",
            "https://app.pagerduty.com",
            "https://identity.pagerduty.com/global/oauth/anonymous",
            "https://identity.pagerduty.com",
            "https://app.pagerduty.com.evil.example/global/oauth/anonymous",
            "https://evil.example",
        ] {
            let error = identity(&token(iss, us.clone(), "acme"), &app)
                .err()
                .unwrap();
            assert_eq!(
                error,
                format!(
                    "the ID token is from {iss:?}, not PagerDuty (https://app.pagerduty.com/global/oauth/anonymous)"
                )
            );
        }
        for (aud, subdomain, why) in [
            (
                json!(["https://api.pagerduty.com"]),
                "acme",
                "another client",
            ),
            (us.clone(), "acme2", "of the account"),
            (
                json!(["https://api.eu.pagerduty.com", CLIENT_ID]),
                "acme",
                "outside the App's region",
            ),
        ] {
            let iss = ISSUER;
            let error = identity(&token(iss, aud, subdomain), &app).err().unwrap();
            assert!(error.contains(why), "{iss} {subdomain}: {error}");
        }
        let nameless = id_token(json!({
            "iss": ISSUER, "aud": us, "subdomain": "acme",
            "account_id": "P1", "sub": "alice@example.com",
        }));
        assert!(
            identity(&nameless, &app)
                .err()
                .unwrap()
                .contains("no user_id")
        );
        assert!(identity("not-a-jwt", &app).is_err());
    }
}
