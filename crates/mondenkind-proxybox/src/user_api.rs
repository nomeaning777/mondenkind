//! The user API: what people reach over the tailnet, on ProxyBox's own node.
//!
//! Nobody says who they are; [`Identity`] reads it off the tailnet. A person sees the
//! environments they approve for and the requests from them, and decides those requests as
//! themselves. Everything else, other people's environments included, is not there as far
//! as they can tell.

use mondenkind_store::Via;
use std::sync::Arc;

use axum::extract::{ConnectInfo, FromRequestParts, Path, Query, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::Response;
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use jiff::Timestamp;
use mondenkind_api as api;
use mondenkind_core::{IsolatedEnvironment, PermissionRequest, Policy, Principal, UserId};
use tracing::{info, warn};

use crate::api::{
    ApiError, ApiResult, ListQuery, environment_view, find_request, request_view, state_name,
};
use crate::duration::span_to_duration;
pub use crate::identity::Person;
use crate::identity::{Identity, Refusal};
use crate::notify::Notifications;
use crate::state::{SharedPolicy, read, write};
use crate::tailnet::{Nodes, TailnetPeer};

/// What every handler works with.
#[derive(Clone)]
pub struct UserApiState {
    pub policy: SharedPolicy,
    /// Says who is behind a tailnet address.
    pub identity: Arc<Identity>,
    /// Told about decided requests.
    pub notifications: Notifications,
    /// The environments' tailnet nodes.
    pub nodes: Option<Arc<Nodes>>,
    /// The egresses.
    pub egresses: Option<Arc<crate::egress::Egresses>>,
    /// The issuer of the tokens programs inside check, whose public keys are read here.
    pub jwt: Option<Arc<crate::jwt::Jwt>>,
    /// People signing in to GitHub.
    pub github_logins: Arc<crate::github_login::Logins>,
    /// People signing in to Google.
    pub google_logins: Arc<crate::google_login::Logins>,
    /// People signing in to PagerDuty, and the tokens of PagerDuty Apps and sign-ins.
    pub pagerduty_logins: Arc<crate::pagerduty_login::Logins>,
    /// People signing in to Slack, and the user tokens of their sign-ins.
    pub slack_logins: Arc<crate::slack_login::Logins>,
    /// The names environments have for one another.
    pub environment_names: crate::environment_names::EnvironmentNames,
}

/// Routes for people. Serve with `into_make_service_with_connect_info::<TailnetPeer>()`.
pub fn user_router(state: UserApiState) -> Router {
    Router::new()
        .route("/v1/me", get(me))
        .route("/v1/environments", get(environments))
        .route("/v1/requests", get(list_requests))
        .route("/v1/requests/{id}", get(get_request))
        .route("/v1/requests/{id}/approve", post(approve))
        .route("/v1/requests/{id}/deny", post(deny))
        .route("/v1/requests/{id}/revoke", post(revoke))
        .route("/v1/requests/{id}/fill", post(fill))
        .route("/v1/secrets", get(list_owned_secrets))
        .route(
            "/v1/secrets/{owner}/{name}",
            put(store_owned_secret).delete(delete_owned_secret),
        )
        .route(
            "/v1/secrets/{owner}/{name}/readable",
            delete(conceal_owned_secret),
        )
        .route("/v1/ssh-keys/{owner}/{name}", post(generate_ssh_key))
        .route("/v1/github/logins", post(start_github_login))
        .route("/v1/github/logins/{id}", get(github_login))
        .route("/v1/google/logins", post(start_google_login))
        .route("/v1/google/logins/{id}", get(google_login))
        .route("/v1/google/logins/{id}/code", post(google_login_code))
        .route("/v1/pagerduty/logins", post(start_pagerduty_login))
        .route("/v1/pagerduty/logins/{id}", get(pagerduty_login))
        .route("/v1/pagerduty/logins/{id}/code", post(pagerduty_login_code))
        .route("/v1/slack/logins", post(start_slack_login))
        .route("/v1/slack/logins/{id}", get(slack_login))
        .route("/v1/slack/logins/{id}/code", post(slack_login_code))
        .route(crate::jwt::JWKS_PATH, get(issuer_jwks))
        .route(crate::jwt::DISCOVERY_PATH, get(issuer_discovery))
        .with_state(state)
}

/// The person behind a request, as handlers receive them.
impl FromRequestParts<UserApiState> for Person {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &UserApiState) -> Result<Self, ApiError> {
        let ConnectInfo(TailnetPeer(peer)) = parts
            .extensions
            .get::<ConnectInfo<TailnetPeer>>()
            .cloned()
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    api::ErrorCode::Internal,
                    "the connection's address is unknown",
                )
            })?;
        Ok(state.identity.person_at(peer.ip()).await?)
    }
}

impl From<Refusal> for ApiError {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Tailnet(_) => ApiError::new(
                StatusCode::BAD_GATEWAY,
                api::ErrorCode::Internal,
                refusal.to_string(),
            ),
            other => ApiError::unknown_person(other.to_string()),
        }
    }
}

/// Whether `user` decides requests from `environment`.
fn approves_for(policy: &Policy, user: &UserId, environment: &IsolatedEnvironment) -> bool {
    policy.approvers(environment).contains(&user)
}

/// Whether `request` is one `person` decides: made from an environment they approve for,
/// while it was its present owner's. What was asked under the name when the environment was
/// someone else's is not theirs to see or decide.
fn decides(policy: &Policy, person: &Person, request: &PermissionRequest) -> bool {
    policy
        .environment(&request.environment)
        .is_some_and(|environment| {
            approves_for(policy, &person.user, environment)
                && policy.is_request_of(environment, request)
        })
}

/// The request `id` if `person` decides it. Otherwise it is unknown to them: other people's
/// requests are not revealed, not even their existence.
fn visible_request<'a>(
    policy: &'a Policy,
    person: &Person,
    id: &str,
) -> Result<&'a PermissionRequest, ApiError> {
    let request = find_request(policy, id)?;
    if decides(policy, person, request) {
        Ok(request)
    } else {
        Err(ApiError::unknown_request(id))
    }
}

/// The issuer's public keys, for the programs on the tailnet that check its tokens. They
/// are read without saying who asks: a service is not a person, and the keys are public.
async fn issuer_jwks(State(UserApiState { jwt, .. }): State<UserApiState>) -> Response {
    crate::jwt::jwks_response(jwt.as_deref())
}

async fn issuer_discovery(State(UserApiState { jwt, .. }): State<UserApiState>) -> Response {
    crate::jwt::discovery_response(jwt.as_deref())
}

async fn me(person: Person) -> ApiResult<api::Me> {
    Ok(Json(api::Me {
        user: person.user.to_string(),
        login: person.login,
        device: person.device,
    }))
}

/// The environments the person approves for.
async fn environments(
    State(UserApiState {
        policy,
        nodes,
        egresses,
        environment_names,
        ..
    }): State<UserApiState>,
    person: Person,
) -> ApiResult<Vec<api::Environment>> {
    let policy = read(&policy);
    Ok(Json(
        policy
            .environments()
            .filter(|environment| approves_for(&policy, &person.user, environment))
            .map(|environment| {
                environment_view(
                    &policy,
                    nodes.as_deref(),
                    egresses.as_deref(),
                    &environment_names,
                    environment,
                )
            })
            .collect(),
    ))
}

/// Requests from the environments the person approves for.
async fn list_requests(
    State(UserApiState { policy, .. }): State<UserApiState>,
    person: Person,
    Query(query): Query<ListQuery>,
) -> ApiResult<Vec<api::PermissionRequest>> {
    let policy = read(&policy);
    let wanted = query.state.as_deref();
    Ok(Json(
        policy
            .requests()
            .filter(|request| decides(&policy, &person, request))
            .filter(|request| wanted.is_none_or(|state| state_name(&request.state) == state))
            .map(|request| request_view(&policy, request))
            .collect(),
    ))
}

async fn get_request(
    State(UserApiState { policy, .. }): State<UserApiState>,
    person: Person,
    Path(id): Path<String>,
) -> ApiResult<api::PermissionRequest> {
    let policy = read(&policy);
    let request = visible_request(&policy, &person, &id)?;
    Ok(Json(request_view(&policy, request)))
}

/// Whether `person` may store and delete the secrets of `owner`: their own, and those of the
/// groups they are a member of.
fn may_keep(policy: &crate::state::PersistentPolicy, person: &Person, owner: &Principal) -> bool {
    match owner {
        Principal::User(user) => *user == person.user,
        Principal::Group(group) => policy.members(group).any(|member| *member == person.user),
    }
}

/// The owner and name in a path, when `person` may keep that owner's secrets.
fn kept(
    policy: &crate::state::PersistentPolicy,
    person: &Person,
    owner: &str,
    name: &str,
) -> Result<(Principal, mondenkind_core::SecretName), ApiError> {
    let owner: Principal = owner
        .parse()
        .map_err(|e| ApiError::invalid(format!("owner {owner:?}: {e}")))?;
    let name = mondenkind_core::SecretName::new(name)
        .map_err(|e| ApiError::invalid(format!("name {name:?}: {e}")))?;
    if !may_keep(policy, person, &owner) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            api::ErrorCode::NotAnApprover,
            format!(
                "{} keeps only their own secrets and their groups' (user:{}, group:<a group of theirs>)",
                person.user, person.user
            ),
        ));
    }
    Ok((owner, name))
}

/// The secrets `person` keeps, theirs and their groups', as stored: never the values.
async fn list_owned_secrets(
    State(UserApiState { policy, .. }): State<UserApiState>,
    person: Person,
) -> ApiResult<Vec<api::OwnedSecret>> {
    let policy = read(&policy);
    let stored = policy.store().owned_secrets().map_err(|error| {
        warn!(%error, "could not read the owners' secrets");
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            api::ErrorCode::Internal,
            "the secrets could not be read",
        )
    })?;
    Ok(Json(
        stored
            .into_iter()
            .filter(|secret| may_keep(&policy, &person, &secret.owner))
            .map(owned_view)
            .collect(),
    ))
}

fn owned_view(secret: mondenkind_store::OwnedSecret) -> api::OwnedSecret {
    api::OwnedSecret {
        owner: secret.owner.to_string(),
        name: secret.name.to_string(),
        kind: secret.spec.kind.name().to_owned(),
        readable: secret.spec.readable && secret.spec.kind.may_be_readable(),
        public_key: match &secret.spec.kind {
            mondenkind_store::SecretKind::SshKey(key) => Some(key.public_key().to_owned()),
            _ => None,
        },
        description: secret.spec.description,
        updated_at: secret.updated_at,
        updated_by: secret.updated_by.to_string(),
        replaced: None,
    }
}

/// The most a stored value may be: a token, a key.
const VALUE_LIMIT: usize = 64 * 1024;

/// Stores a secret of `owner`'s, as `person`, sealed with ProxyBox's key; replaces one of the
/// same name. Environments then holding a set that names it use it. Whether they may read
/// its value is said here, with the value, and nowhere else.
async fn store_owned_secret(
    State(UserApiState {
        policy,
        slack_logins,
        ..
    }): State<UserApiState>,
    person: Person,
    Path((owner, name)): Path<(String, String)>,
    Json(body): Json<api::StoreSecret>,
) -> ApiResult<api::OwnedSecret> {
    let vault = crate::secrets::vault().ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_FOUND,
            api::ErrorCode::InvalidRequest,
            "this ProxyBox keeps no owners' secrets ([secrets] key_file is not configured)",
        )
    })?;
    let value = body.value.trim();
    if value.is_empty() || value.len() > VALUE_LIMIT {
        return Err(ApiError::invalid(format!(
            "value: between 1 and {VALUE_LIMIT} bytes"
        )));
    }
    let config = body
        .config
        .as_ref()
        .map_or_else(|| "{}".to_owned(), serde_json::Value::to_string);
    let kind = mondenkind_store::SecretKind::from_parts(&body.kind, &config)
        .map_err(|e| ApiError::invalid(format!("kind: {e}")))?;
    if kind.is_made_by_sign_in() {
        let service = match kind {
            mondenkind_store::SecretKind::GoogleUser(_) => "google",
            mondenkind_store::SecretKind::PagerdutyUser(_) => "pagerduty",
            mondenkind_store::SecretKind::SlackUser(_) => "slack",
            _ => "github",
        };
        return Err(ApiError::invalid(format!(
            "kind: a {} comes from signing in: mondenkind user {service} login",
            kind.name()
        )));
    }
    if kind.is_generated() {
        return Err(ApiError::invalid(
            "kind: an ssh-key is made by ProxyBox, so that the private key is nowhere else: mondenkind user ssh-key create",
        ));
    }
    if kind.is_declared_only() {
        return Err(ApiError::invalid(format!(
            "kind: a {}'s tokens are made by ProxyBox's own service account, so only definitions declare one",
            kind.name()
        )));
    }
    if body.readable && !kind.may_be_readable() {
        return Err(ApiError::invalid(format!(
            "readable: a {} is never handed out",
            kind.name()
        )));
    }
    let (secret, secret_ref, replaced) = {
        let mut policy = write(&policy);
        let (owner, name) = kept(&policy, &person, &owner, &name)?;
        let secret_ref = mondenkind_core::SecretRef::new(owner.clone(), name.clone());
        let (nonce, sealed) = vault.seal(&secret_ref, value);
        let secret = mondenkind_store::OwnedSecret {
            owner,
            name,
            spec: mondenkind_store::SecretSpec {
                kind,
                source: mondenkind_store::SecretSource::Stored { nonce, sealed },
                description: body.description.clone(),
                readable: body.readable,
            },
            updated_at: Timestamp::now(),
            updated_by: person.user.clone(),
        };
        // A Slack sign-in stored over is ended once the new value is stored, unless the new
        // value is its token.
        let before = crate::slack_login::sign_in_at(&policy, &secret_ref);
        policy.put_owned_secret(secret.clone())?;
        let slack = slack_logins.slack();
        let replaced = before.map(|before| {
            let kept = slack.forget(&secret_ref, &before.2);
            crate::slack_login::ending(&policy, slack, &secret_ref, before, kept, true)
        });
        (secret, secret_ref, replaced)
    };
    info!(
        secret = %secret_ref, kind = secret.spec.kind.name(), readable = secret.spec.readable,
        by = %person.user, login = %person.login, device = %person.device, "owner's secret stored"
    );
    let mut view = owned_view(secret);
    if let Some(replaced) = replaced {
        view.replaced = slack_logins
            .end(replaced, crate::slack_login::Why::Replaced)
            .await;
    }
    Ok(Json(view))
}

/// Makes an SSH key for `owner`, as `person`, and keeps it as their secret: the private key
/// sealed with ProxyBox's key and never shown, the public half in the answer. A name already
/// kept is refused: a new key would lock out whatever the old one was registered with.
async fn generate_ssh_key(
    State(UserApiState { policy, .. }): State<UserApiState>,
    person: Person,
    Path((owner, name)): Path<(String, String)>,
    body: Option<Json<api::GenerateSshKey>>,
) -> ApiResult<api::OwnedSecret> {
    let vault = crate::secrets::vault().ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_FOUND,
            api::ErrorCode::InvalidRequest,
            "this ProxyBox keeps no owners' secrets ([secrets] key_file is not configured)",
        )
    })?;
    let description = body.map(|Json(body)| body.description).unwrap_or_default();
    let mut policy = write(&policy);
    let (owner, name) = kept(&policy, &person, &owner, &name)?;
    let secret_ref = mondenkind_core::SecretRef::new(owner.clone(), name.clone());
    let exists = policy
        .store()
        .owned_secrets()
        .map_err(crate::state::WriteError::from)?
        .iter()
        .any(|secret| secret.owner == owner && secret.name == name);
    if exists {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            api::ErrorCode::SecretExists,
            format!(
                "{owner} already keeps a secret {name}; a new key would replace it and lock out whatever holds its public half. Remove it first (mondenkind user secret rm) or choose another name"
            ),
        ));
    }
    let made = crate::ssh::generate(&secret_ref.to_string()).map_err(|error| {
        warn!(%error, secret = %secret_ref, "could not make an SSH key");
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            api::ErrorCode::Internal,
            "the key could not be made",
        )
    })?;
    let key = mondenkind_store::SshKey::new(&made.public_key)
        .map_err(|e| ApiError::invalid(format!("name: {e}")))?;
    let (nonce, sealed) = vault.seal(&secret_ref, &made.value);
    let secret = mondenkind_store::OwnedSecret {
        owner,
        name,
        spec: mondenkind_store::SecretSpec {
            kind: mondenkind_store::SecretKind::SshKey(key),
            source: mondenkind_store::SecretSource::Stored { nonce, sealed },
            description,
            readable: false,
        },
        updated_at: Timestamp::now(),
        updated_by: person.user.clone(),
    };
    policy.put_owned_secret(secret.clone())?;
    info!(
        secret = %secret_ref, by = %person.user, login = %person.login, device = %person.device,
        "SSH key made for its owner"
    );
    Ok(Json(owned_view(secret)))
}

/// Makes a secret of `owner`'s one that is not handed out, as `person`. There is no way
/// back: only a new value, stored as readable, is read again.
async fn conceal_owned_secret(
    State(UserApiState { policy, .. }): State<UserApiState>,
    person: Person,
    Path((owner, name)): Path<(String, String)>,
) -> ApiResult<api::OwnedSecret> {
    let mut policy = write(&policy);
    let (owner, name) = kept(&policy, &person, &owner, &name)?;
    let concealed = policy.conceal_owned_secret(&owner, &name, &person.user, Timestamp::now())?;
    let secret = policy
        .store()
        .owned_secrets()
        .map_err(crate::state::WriteError::from)?
        .into_iter()
        .find(|secret| secret.owner == owner && secret.name == name)
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                api::ErrorCode::UnknownSecret,
                format!("{owner} stored no secret {name}"),
            )
        })?;
    if concealed {
        info!(
            secret = %mondenkind_core::SecretRef::new(owner, name), by = %person.user,
            login = %person.login, device = %person.device, "owner's secret is no longer handed out"
        );
    }
    Ok(Json(owned_view(secret)))
}

/// What forgetting a PagerDuty sign-in leaves, which ProxyBox cannot end.
const PAGERDUTY_LAPSING: &str = "PagerDuty has no way to revoke a token, so the access tokens it already gave lapse on their own within a day; to end them now, use Revoke All Tokens in the App's settings on PagerDuty, which ends every token of the App, everyone's";

/// Forgets a secret of `owner`'s, as `person`; a sign-in is ended on GitHub, Google or Slack
/// too, and the tokens ProxyBox kept of a PagerDuty App or sign-in are dropped. A temporary
/// secret is forgotten by revoking the request that brought it.
async fn delete_owned_secret(
    State(UserApiState {
        policy,
        github_logins,
        pagerduty_logins,
        google_logins,
        slack_logins,
        notifications,
        ..
    }): State<UserApiState>,
    person: Person,
    Path((owner, name)): Path<(String, String)>,
) -> ApiResult<api::DeletedSecret> {
    let (owner, name) = kept(&read(&policy), &person, &owner, &name)?;
    if name.is_temporary() {
        let now = Timestamp::now();
        let mut policy = write(&policy);
        let id = policy
            .temporary_secret_request(&owner, &name, now)
            .map(|request| request.id.clone())
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::NOT_FOUND,
                    api::ErrorCode::UnknownSecret,
                    format!("{owner} has no temporary secret {name} in force"),
                )
            })?;
        policy.revoke_request(&id, &person.user, now, Via::Tailnet)?;
        info!(
            request = %id, secret = %mondenkind_core::SecretRef::new(owner.clone(), name.clone()),
            by = %person.user, login = %person.login, device = %person.device,
            "temporary secret removed: permission request revoked"
        );
        notifications.changed(&id);
        return Ok(Json(api::DeletedSecret {
            owner: owner.to_string(),
            name: name.to_string(),
            sign_in: None,
            kind: None,
        }));
    }
    let secret = mondenkind_core::SecretRef::new(owner.clone(), name.clone());
    let github = github_logins.github();
    // A sign-in is not renewed while it is forgotten: a renewal would store a refresh token
    // after it, or use up the one it is ended with.
    let held = github.hold_sign_in(&secret).await;
    // A Google sign-in is forgotten and ended alone with its project: no sign-in of the same
    // grant is stored meanwhile, only to be ended with it. What is deleted is what was stored
    // when that began; signed in again meanwhile, the project is the new one's.
    let seen = |policy: &crate::state::PersistentPolicy| {
        crate::google_login::sign_in_at(policy, &secret).map(|(user, nonce, _)| (user, nonce))
    };
    let mut alone = None;
    let (signed_in, google, slack, kind) = loop {
        let now = seen(&read(&policy));
        if now.as_ref() != alone.as_ref().map(|(seen, _)| seen) {
            // Let go of the project held for what was seen before: the one now may be the
            // same project, whose lock is then taken anew.
            alone = None;
            if let Some(now) = now {
                let guard = google_logins.alone_with(&now.0.client_id).await;
                alone = Some((now, guard));
            }
            continue;
        }
        let mut policy = write(&policy);
        if seen(&policy).as_ref() != alone.as_ref().map(|(seen, _)| seen) {
            continue;
        }
        let signed_in = crate::github_user::sign_in_at(&policy, &secret);
        let google = crate::google_login::sign_in_at(&policy, &secret);
        let slack = crate::slack_login::sign_in_at(&policy, &secret);
        let kind = policy
            .definitions()
            .secret(&owner, &name)
            .map(|spec| spec.kind.clone());
        if !policy.delete_owned_secret(&owner, &name, &person.user, Timestamp::now())? {
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                api::ErrorCode::UnknownSecret,
                format!("{owner} stored no secret {name}"),
            ));
        }
        // Its kept user token goes under the lock it went under, so that none of a sign-in
        // stored there since goes with it; what else holds its token is read once it is gone.
        let slack = slack.map(|before| {
            let kept = slack_logins.slack().forget(&secret, &before.2);
            crate::slack_login::ending(&policy, slack_logins.slack(), &secret, before, kept, false)
        });
        break (signed_in, google, slack, kind);
    };
    let tokens = github.take_tokens(&secret);
    drop(held);
    // Gone from the policy, a sign-in or an App makes no token any more; what is kept goes.
    pagerduty_logins.pagerduty().forget(&secret);
    info!(%secret, by = %person.user, "owner's secret deleted");
    let (sign_in, kind) = match (signed_in, google, slack, kind) {
        (Some((user, refresh)), _, _, _) => (
            Some(github.end_sign_in(&policy, &user, refresh, tokens).await),
            Some("github-user"),
        ),
        (None, Some((_, _, refresh)), _, _) => (
            Some(google_logins.end(&secret, refresh).await),
            Some("google-user"),
        ),
        (None, None, Some(ending), _) => (
            slack_logins
                .end(ending, crate::slack_login::Why::Removed)
                .await,
            Some("slack-user"),
        ),
        (None, None, None, Some(mondenkind_store::SecretKind::PagerdutyUser(_))) => (
            Some(api::SignInEnd {
                state: api::SignInEndState::Lapsing,
                reason: Some(PAGERDUTY_LAPSING.to_owned()),
                service: api::SignInService::Pagerduty,
            }),
            Some("pagerduty-user"),
        ),
        _ => (None, None),
    };
    drop(alone);
    Ok(Json(api::DeletedSecret {
        owner: owner.to_string(),
        name: name.to_string(),
        sign_in,
        kind: kind.map(str::to_owned),
    }))
}

/// Starts `person` signing in to GitHub through a `github-oauth-app` they keep, or a group of
/// theirs keeps; the sign-in becomes their own `github-user` secret.
async fn start_github_login(
    State(UserApiState {
        policy,
        github_logins,
        ..
    }): State<UserApiState>,
    person: Person,
    Json(body): Json<api::StartGithubLogin>,
) -> ApiResult<api::GithubLogin> {
    if crate::secrets::vault().is_none() {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            api::ErrorCode::InvalidRequest,
            "this ProxyBox keeps no owners' secrets ([secrets] key_file is not configured)",
        ));
    }
    let (app_ref, app, name) = {
        let policy = read(&policy);
        let app_ref: mondenkind_core::SecretRef = body
            .app
            .parse()
            .map_err(|e| ApiError::invalid(format!("app {:?}: {e}", body.app)))?;
        if !may_keep(&policy, &person, &app_ref.owner) {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                api::ErrorCode::NotAnApprover,
                format!(
                    "{} signs in only through Apps they keep or their groups keep",
                    person.user
                ),
            ));
        }
        let spec = policy
            .definitions()
            .secret(&app_ref.owner, &app_ref.name)
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::NOT_FOUND,
                    api::ErrorCode::UnknownSecret,
                    format!("{app_ref} is no secret"),
                )
            })?;
        let mondenkind_store::SecretKind::GithubOauthApp(app) = &spec.kind else {
            return Err(ApiError::invalid(format!(
                "{app_ref} is a {}, not a github-oauth-app",
                spec.kind.name()
            )));
        };
        let name = body
            .name
            .as_deref()
            .unwrap_or(crate::github_login::DEFAULT_NAME);
        let name = mondenkind_core::SecretName::new(name)
            .map_err(|e| ApiError::invalid(format!("name {name:?}: {e}")))?;
        let owner = Principal::User(person.user.clone());
        // Refused now rather than once the person has signed in.
        if name.is_temporary() {
            return Err(crate::state::WriteError::Reserved { name }.into());
        }
        if policy.declares(&owner, &name) {
            return Err(crate::state::WriteError::Declared { owner, name }.into());
        }
        let secret = mondenkind_core::SecretRef::new(owner, name.clone());
        if let Some(kind) = crate::github_login::other_secret_at(&policy, &secret) {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                api::ErrorCode::InvalidRequest,
                crate::github_login::taken(&secret, kind),
            ));
        }
        (app_ref, app.clone(), name)
    };
    let started = github_logins
        .start(person.user.clone(), app_ref, app, name)
        .await
        .map_err(|error| match error {
            crate::github_login::LoginError::TooMany { .. } => ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                api::ErrorCode::InvalidRequest,
                error.to_string(),
            ),
            _ => ApiError::new(
                StatusCode::BAD_GATEWAY,
                api::ErrorCode::Internal,
                error.to_string(),
            ),
        })?;
    // ProxyBox logs the sign-in itself; this says from where.
    info!(by = %person.user, login = %person.login, device = %person.device, sign_in = %started.id, "GitHub sign-in asked for");
    Ok(Json(started))
}

/// Where a sign-in `person` started is.
async fn github_login(
    State(UserApiState { github_logins, .. }): State<UserApiState>,
    person: Person,
    Path(id): Path<String>,
) -> ApiResult<api::GithubLogin> {
    github_logins
        .view(&id, &person.user)
        .map(Json)
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                api::ErrorCode::InvalidRequest,
                format!(
                    "{} started no sign-in {id}, or it finished long ago",
                    person.user
                ),
            )
        })
}

/// Starts `person` signing in to Google through a `google-oauth-client` they keep, or a group
/// of theirs keeps; the sign-in becomes their own `google-user` secret once their CLI hands
/// over the code Google sends them back with.
async fn start_google_login(
    State(UserApiState {
        policy,
        google_logins,
        ..
    }): State<UserApiState>,
    person: Person,
    Json(body): Json<api::StartGoogleLogin>,
) -> ApiResult<api::GoogleLogin> {
    if crate::secrets::vault().is_none() {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            api::ErrorCode::InvalidRequest,
            "this ProxyBox keeps no owners' secrets ([secrets] key_file is not configured)",
        ));
    }
    crate::google_login::check_redirect_uri(&body.redirect_uri).map_err(ApiError::invalid)?;
    let scopes = crate::google_login::scopes_to_ask(&body.scopes).map_err(ApiError::invalid)?;
    let (client_ref, client, name) = {
        let policy = read(&policy);
        let client_ref: mondenkind_core::SecretRef = body
            .client
            .parse()
            .map_err(|e| ApiError::invalid(format!("client {:?}: {e}", body.client)))?;
        if !may_keep(&policy, &person, &client_ref.owner) {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                api::ErrorCode::NotAnApprover,
                format!(
                    "{} signs in only through clients they keep or their groups keep",
                    person.user
                ),
            ));
        }
        let spec = policy
            .definitions()
            .secret(&client_ref.owner, &client_ref.name)
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::NOT_FOUND,
                    api::ErrorCode::UnknownSecret,
                    format!("{client_ref} is no secret"),
                )
            })?;
        let mondenkind_store::SecretKind::GoogleOauthClient(client) = &spec.kind else {
            return Err(ApiError::invalid(format!(
                "{client_ref} is a {}, not a google-oauth-client",
                spec.kind.name()
            )));
        };
        let name = body
            .name
            .as_deref()
            .unwrap_or(crate::google_login::DEFAULT_NAME);
        let name = mondenkind_core::SecretName::new(name)
            .map_err(|e| ApiError::invalid(format!("name {name:?}: {e}")))?;
        let owner = Principal::User(person.user.clone());
        // Refused now rather than once the person has signed in.
        if name.is_temporary() {
            return Err(crate::state::WriteError::Reserved { name }.into());
        }
        if policy.declares(&owner, &name) {
            return Err(crate::state::WriteError::Declared { owner, name }.into());
        }
        let secret = mondenkind_core::SecretRef::new(owner, name.clone());
        if let Some(kind) = crate::google_login::other_secret_at(&policy, &secret) {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                api::ErrorCode::InvalidRequest,
                crate::google_login::taken(&secret, kind),
            ));
        }
        (client_ref, client.clone(), name)
    };
    let started = google_logins
        .start(
            person.user.clone(),
            client_ref,
            client,
            name,
            scopes,
            body.redirect_uri,
        )
        .await
        .map_err(|error| match error {
            crate::google_login::LoginError::TooMany { .. } => ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                api::ErrorCode::InvalidRequest,
                error.to_string(),
            ),
            crate::google_login::LoginError::Busy => ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                api::ErrorCode::Internal,
                error.to_string(),
            ),
        })?;
    // ProxyBox logs the sign-in itself; this says from where.
    info!(by = %person.user, login = %person.login, device = %person.device, sign_in = %started.id, "Google sign-in asked for");
    Ok(Json(started))
}

/// Where a sign-in to Google `person` started is.
async fn google_login(
    State(UserApiState { google_logins, .. }): State<UserApiState>,
    person: Person,
    Path(id): Path<String>,
) -> ApiResult<api::GoogleLogin> {
    google_logins
        .view(&id, &person.user)
        .map(Json)
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                api::ErrorCode::InvalidRequest,
                format!(
                    "{} started no sign-in {id}, or it finished long ago",
                    person.user
                ),
            )
        })
}

/// The code Google sent `person` back with, for their sign-in: traded for tokens, and the
/// sign-in stored. Answers once that is done, or has failed.
async fn google_login_code(
    State(UserApiState { google_logins, .. }): State<UserApiState>,
    person: Person,
    Path(id): Path<String>,
    Json(body): Json<api::GoogleLoginCode>,
) -> ApiResult<api::GoogleLogin> {
    let done = google_logins
        .code(&id, &person.user, body.code, &body.state)
        .await
        .map_err(|error| {
            let status = match error {
                crate::google_login::CodeError::Unknown { .. } => StatusCode::NOT_FOUND,
                crate::google_login::CodeError::NotWaiting => StatusCode::CONFLICT,
                crate::google_login::CodeError::State => StatusCode::UNPROCESSABLE_ENTITY,
            };
            ApiError::new(status, api::ErrorCode::InvalidRequest, error.to_string())
        })?;
    info!(by = %person.user, login = %person.login, device = %person.device, sign_in = %done.id, state = ?done.state, "Google sign-in code handed over");
    Ok(Json(done))
}

/// Starts `person` signing in to PagerDuty through a `pagerduty-app` they keep, or a group of
/// theirs keeps; the sign-in becomes their own `pagerduty-user` secret once their CLI hands
/// over the code PagerDuty sends them back with. What the App does not allow is refused here,
/// before anyone is sent to PagerDuty.
async fn start_pagerduty_login(
    State(UserApiState {
        policy,
        pagerduty_logins,
        ..
    }): State<UserApiState>,
    person: Person,
    Json(body): Json<api::StartPagerdutyLogin>,
) -> ApiResult<api::PagerdutyLogin> {
    if crate::secrets::vault().is_none() {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            api::ErrorCode::InvalidRequest,
            "this ProxyBox keeps no owners' secrets ([secrets] key_file is not configured)",
        ));
    }
    let (app_ref, app, name, scopes) = {
        let policy = read(&policy);
        let app_ref: mondenkind_core::SecretRef = body
            .app
            .parse()
            .map_err(|e| ApiError::invalid(format!("app {:?}: {e}", body.app)))?;
        if !may_keep(&policy, &person, &app_ref.owner) {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                api::ErrorCode::NotAnApprover,
                format!(
                    "{} signs in only through Apps they keep or their groups keep",
                    person.user
                ),
            ));
        }
        let spec = policy
            .definitions()
            .secret(&app_ref.owner, &app_ref.name)
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::NOT_FOUND,
                    api::ErrorCode::UnknownSecret,
                    format!("{app_ref} is no secret"),
                )
            })?;
        let mondenkind_store::SecretKind::PagerdutyApp(app) = &spec.kind else {
            return Err(ApiError::invalid(format!(
                "{app_ref} is a {}, not a pagerduty-app",
                spec.kind.name()
            )));
        };
        if app.redirect_uri.is_none() {
            return Err(ApiError::invalid(
                crate::pagerduty_login::LoginError::NoRedirect(app_ref.clone()).to_string(),
            ));
        }
        let scopes = crate::pagerduty_login::scopes_to_ask(app, &body.scopes, body.readonly)
            .map_err(ApiError::invalid)?;
        let name = body
            .name
            .as_deref()
            .unwrap_or(crate::pagerduty_login::DEFAULT_NAME);
        let name = mondenkind_core::SecretName::new(name)
            .map_err(|e| ApiError::invalid(format!("name {name:?}: {e}")))?;
        let owner = Principal::User(person.user.clone());
        // Refused now rather than once the person has signed in.
        if name.is_temporary() {
            return Err(crate::state::WriteError::Reserved { name }.into());
        }
        if policy.declares(&owner, &name) {
            return Err(crate::state::WriteError::Declared { owner, name }.into());
        }
        let secret = mondenkind_core::SecretRef::new(owner, name.clone());
        if let Some(kind) = crate::pagerduty_login::other_secret_at(&policy, &secret) {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                api::ErrorCode::InvalidRequest,
                crate::pagerduty_login::taken(&secret, kind),
            ));
        }
        (app_ref, app.clone(), name, scopes)
    };
    let started = pagerduty_logins
        .start(person.user.clone(), app_ref, app, name, scopes)
        .map_err(|error| match error {
            crate::pagerduty_login::LoginError::TooMany { .. } => ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                api::ErrorCode::InvalidRequest,
                error.to_string(),
            ),
            crate::pagerduty_login::LoginError::NoRedirect(_) => {
                ApiError::invalid(error.to_string())
            }
        })?;
    // ProxyBox logs the sign-in itself; this says from where.
    info!(by = %person.user, login = %person.login, device = %person.device, sign_in = %started.id, "PagerDuty sign-in asked for");
    Ok(Json(started))
}

/// Where a sign-in to PagerDuty `person` started is.
async fn pagerduty_login(
    State(UserApiState {
        pagerduty_logins, ..
    }): State<UserApiState>,
    person: Person,
    Path(id): Path<String>,
) -> ApiResult<api::PagerdutyLogin> {
    pagerduty_logins
        .view(&id, &person.user)
        .map(Json)
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                api::ErrorCode::InvalidRequest,
                format!(
                    "{} started no sign-in {id}, or it finished long ago",
                    person.user
                ),
            )
        })
}

/// The code PagerDuty sent `person` back with, for their sign-in: traded for tokens, and the
/// sign-in stored. Answers once that is done, or has failed.
async fn pagerduty_login_code(
    State(UserApiState {
        pagerduty_logins, ..
    }): State<UserApiState>,
    person: Person,
    Path(id): Path<String>,
    Json(body): Json<api::PagerdutyLoginCode>,
) -> ApiResult<api::PagerdutyLogin> {
    let done = pagerduty_logins
        .code(&id, &person.user, body.code, &body.state)
        .await
        .map_err(|error| {
            let status = match error {
                crate::pagerduty_login::CodeError::Unknown { .. } => StatusCode::NOT_FOUND,
                crate::pagerduty_login::CodeError::NotWaiting => StatusCode::CONFLICT,
                crate::pagerduty_login::CodeError::State => StatusCode::UNPROCESSABLE_ENTITY,
            };
            ApiError::new(status, api::ErrorCode::InvalidRequest, error.to_string())
        })?;
    info!(by = %person.user, login = %person.login, device = %person.device, sign_in = %done.id, state = ?done.state, "PagerDuty sign-in code handed over");
    Ok(Json(done))
}

/// Starts `person` signing in to Slack through a `slack-oauth-app` they keep, or a group of
/// theirs keeps; the sign-in becomes their own `slack-user` secret once their CLI hands over
/// the code Slack sends them back with. What the app's definition does not list is refused
/// here, before anyone is sent to Slack.
async fn start_slack_login(
    State(UserApiState {
        policy,
        slack_logins,
        ..
    }): State<UserApiState>,
    person: Person,
    Json(body): Json<api::StartSlackLogin>,
) -> ApiResult<api::SlackLogin> {
    if crate::secrets::vault().is_none() {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            api::ErrorCode::InvalidRequest,
            "this ProxyBox keeps no owners' secrets ([secrets] key_file is not configured)",
        ));
    }
    let (app_ref, app, name, scopes) = {
        let policy = read(&policy);
        let app_ref: mondenkind_core::SecretRef = body
            .app
            .parse()
            .map_err(|e| ApiError::invalid(format!("app {:?}: {e}", body.app)))?;
        if !may_keep(&policy, &person, &app_ref.owner) {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                api::ErrorCode::NotAnApprover,
                format!(
                    "{} signs in only through apps they keep or their groups keep",
                    person.user
                ),
            ));
        }
        let spec = policy
            .definitions()
            .secret(&app_ref.owner, &app_ref.name)
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::NOT_FOUND,
                    api::ErrorCode::UnknownSecret,
                    format!("{app_ref} is no secret"),
                )
            })?;
        let mondenkind_store::SecretKind::SlackOauthApp(app) = &spec.kind else {
            return Err(ApiError::invalid(format!(
                "{app_ref} is a {}, not a slack-oauth-app",
                spec.kind.name()
            )));
        };
        let scopes =
            crate::slack_login::scopes_to_ask(app, &body.scopes).map_err(ApiError::invalid)?;
        let name = body
            .name
            .as_deref()
            .unwrap_or(crate::slack_login::DEFAULT_NAME);
        let name = mondenkind_core::SecretName::new(name)
            .map_err(|e| ApiError::invalid(format!("name {name:?}: {e}")))?;
        let owner = Principal::User(person.user.clone());
        // Refused now rather than once the person has signed in.
        if name.is_temporary() {
            return Err(crate::state::WriteError::Reserved { name }.into());
        }
        if policy.declares(&owner, &name) {
            return Err(crate::state::WriteError::Declared { owner, name }.into());
        }
        let secret = mondenkind_core::SecretRef::new(owner, name.clone());
        if let Some(kind) = crate::slack_login::other_secret_at(&policy, &secret) {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                api::ErrorCode::InvalidRequest,
                crate::slack_login::taken(&secret, kind),
            ));
        }
        (app_ref, app.clone(), name, scopes)
    };
    let started = slack_logins
        .start(person.user.clone(), app_ref, app, name, scopes)
        .map_err(|error| match error {
            crate::slack_login::LoginError::TooMany { .. } => ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                api::ErrorCode::InvalidRequest,
                error.to_string(),
            ),
        })?;
    // ProxyBox logs the sign-in itself; this says from where.
    info!(by = %person.user, login = %person.login, device = %person.device, sign_in = %started.id, "Slack sign-in asked for");
    Ok(Json(started))
}

/// Where a sign-in to Slack `person` started is.
async fn slack_login(
    State(UserApiState { slack_logins, .. }): State<UserApiState>,
    person: Person,
    Path(id): Path<String>,
) -> ApiResult<api::SlackLogin> {
    slack_logins
        .view(&id, &person.user)
        .map(Json)
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::NOT_FOUND,
                api::ErrorCode::InvalidRequest,
                format!(
                    "{} started no sign-in {id}, or it finished long ago",
                    person.user
                ),
            )
        })
}

/// The code Slack sent `person` back with, for their sign-in: traded for the user token, and
/// the sign-in stored. Answers once that is done, or has failed.
async fn slack_login_code(
    State(UserApiState { slack_logins, .. }): State<UserApiState>,
    person: Person,
    Path(id): Path<String>,
    Json(body): Json<api::SlackLoginCode>,
) -> ApiResult<api::SlackLogin> {
    let done = slack_logins
        .code(&id, &person.user, body.code, &body.state)
        .await
        .map_err(|error| {
            let status = match error {
                crate::slack_login::CodeError::Unknown { .. } => StatusCode::NOT_FOUND,
                crate::slack_login::CodeError::NotWaiting => StatusCode::CONFLICT,
                crate::slack_login::CodeError::State => StatusCode::UNPROCESSABLE_ENTITY,
            };
            ApiError::new(status, api::ErrorCode::InvalidRequest, error.to_string())
        })?;
    info!(by = %person.user, login = %person.login, device = %person.device, sign_in = %done.id, state = ?done.state, "Slack sign-in code handed over");
    Ok(Json(done))
}

/// Gives the value of the temporary secret that request `id` declares, as `person`, which
/// approves the request: from now, for as long as it asks or for less. A value is given
/// once: there is no giving another, and none for a request that declares no secret.
async fn fill(
    State(UserApiState {
        policy,
        notifications,
        ..
    }): State<UserApiState>,
    person: Person,
    Path(id): Path<String>,
    Json(body): Json<api::FillSecret>,
) -> ApiResult<api::PermissionRequest> {
    let vault = crate::secrets::vault().ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_FOUND,
            api::ErrorCode::InvalidRequest,
            "this ProxyBox keeps no owners' secrets ([secrets] key_file is not configured)",
        )
    })?;
    let value = body.value.trim();
    if value.is_empty() || value.len() > VALUE_LIMIT {
        return Err(ApiError::invalid(format!(
            "value: between 1 and {VALUE_LIMIT} bytes"
        )));
    }
    let shorter = body
        .expires_in
        .map(|span| span_to_duration(span).map_err(|e| ApiError::invalid(e.to_string())))
        .transpose()?;
    let now = Timestamp::now();
    let mut policy = write(&policy);
    let request = visible_request(&policy, &person, &id)?;
    let id = request.id.clone();
    let Some(secret) = crate::state::temporary_ref(&policy, request) else {
        return Err(mondenkind_core::PolicyError::NoTemporarySecret(id).into());
    };
    let asked = request.requested_for.ok_or_else(|| {
        ApiError::invalid(format!("request {id} says for how long it asks nothing"))
    })?;
    let lasts = match shorter {
        Some(shorter) if shorter > asked => {
            return Err(ApiError::invalid(format!(
                "expires_in: the value lasts as long as the request asks, {asked:#}, or less"
            )));
        }
        Some(shorter) => shorter,
        None => asked,
    };
    let sealed = vault.seal(&secret, value);
    policy.fill_temporary_secret(&id, &person.user, now, now + lasts, sealed, Via::Tailnet)?;
    info!(
        request = %id, %secret, by = %person.user, login = %person.login,
        device = %person.device, via = "tailnet", expires_at = %(now + lasts),
        "temporary secret given: permission request approved"
    );
    notifications.changed(&id);
    Ok(Json(request_view(
        &policy,
        policy.request(&id).expect("exists"),
    )))
}

async fn approve(
    State(UserApiState {
        policy,
        notifications,
        ..
    }): State<UserApiState>,
    person: Person,
    Path(id): Path<String>,
    Json(body): Json<api::Approval>,
) -> ApiResult<api::PermissionRequest> {
    let now = Timestamp::now();
    let expires_at = body
        .expires_in
        .map(|span| span_to_duration(span).map_err(|e| ApiError::invalid(e.to_string())))
        .transpose()?
        .map(|duration| now + duration);
    let mut policy = write(&policy);
    let id = visible_request(&policy, &person, &id)?.id.clone();
    policy.approve_request(&id, &person.user, now, expires_at, Via::Tailnet)?;
    info!(
        request = %id, by = %person.user, login = %person.login, device = %person.device,
        via = "tailnet", ?expires_at, "permission request approved"
    );
    notifications.changed(&id);
    Ok(Json(request_view(
        &policy,
        policy.request(&id).expect("exists"),
    )))
}

async fn deny(
    State(UserApiState {
        policy,
        notifications,
        ..
    }): State<UserApiState>,
    person: Person,
    Path(id): Path<String>,
    Json(body): Json<api::Denial>,
) -> ApiResult<api::PermissionRequest> {
    let mut policy = write(&policy);
    let id = visible_request(&policy, &person, &id)?.id.clone();
    policy.deny_request(
        &id,
        &person.user,
        Timestamp::now(),
        body.reason,
        Via::Tailnet,
    )?;
    info!(
        request = %id, by = %person.user, login = %person.login, device = %person.device,
        via = "tailnet", "permission request denied"
    );
    notifications.changed(&id);
    Ok(Json(request_view(
        &policy,
        policy.request(&id).expect("exists"),
    )))
}

async fn revoke(
    State(UserApiState {
        policy,
        notifications,
        ..
    }): State<UserApiState>,
    person: Person,
    Path(id): Path<String>,
) -> ApiResult<api::PermissionRequest> {
    let mut policy = write(&policy);
    let id = visible_request(&policy, &person, &id)?.id.clone();
    policy.revoke_request(&id, &person.user, Timestamp::now(), Via::Tailnet)?;
    info!(
        request = %id, by = %person.user, login = %person.login, device = %person.device,
        via = "tailnet", "permission request revoked"
    );
    notifications.changed(&id);
    Ok(Json(request_view(
        &policy,
        policy.request(&id).expect("exists"),
    )))
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::net::{Ipv4Addr, SocketAddr};

    use axum::body::Body;
    use axum::http::{Request, header};
    use http_body_util::BodyExt;
    use jiff::SignedDuration;
    use mondenkind_core::{
        Attachment, DomainMatcher, DomainName, EnvironmentId, GroupId, Permission, PermissionSet,
        PermissionSetId, Principal, RequestId, RequestedItem,
    };
    use mondenkind_store::{Contacts, Definitions};
    use mondenkind_tailnet::fake::FakeTailnet;
    use mondenkind_tailnet::{NodeConfig, Tailnet};
    use serde_json::{Value, json};
    use tower::ServiceExt;

    use super::*;
    use crate::definitions::TAILSCALE_CHANNEL;

    const LAPTOP: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 10);
    const SERVER: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 11);
    const UNMAPPED: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 12);
    const NOBODY: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 13);
    const BOBS_LAPTOP: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 20);

    /// alice is `alice@example.com`, bob `bob@example.com`. alice owns `dev` and is, with
    /// carol, a member of `ops`, which owns `shared`; bob owns `other`. All three may
    /// request `prod` (1h at most). On the tailnet: alice's laptop, a tagged server she
    /// added, a device of a login no user carries, and bob's laptop.
    async fn router() -> (Router, SharedPolicy) {
        router_with(None).await
    }

    async fn router_with(jwt: Option<Arc<crate::jwt::Jwt>>) -> (Router, SharedPolicy) {
        router_minting(jwt, Arc::new(crate::github::tests::test_minter())).await
    }

    async fn router_minting(
        jwt: Option<Arc<crate::jwt::Jwt>>,
        github: Arc<crate::github::Minter>,
    ) -> (Router, SharedPolicy) {
        // Nothing listens there: no test that reaches Google comes this way.
        let google = Arc::new(crate::google::tests::test_google(
            "http://127.0.0.1:9".to_owned(),
        ));
        let (router, policy, _) = router_talking_to(jwt, github, google).await;
        (router, policy)
    }

    async fn router_talking_to(
        jwt: Option<Arc<crate::jwt::Jwt>>,
        github: Arc<crate::github::Minter>,
        google: Arc<crate::google::Google>,
    ) -> (Router, SharedPolicy, Arc<crate::google_login::Logins>) {
        // Nothing listens there: no test that reaches PagerDuty or Slack comes this way.
        let pagerduty = Arc::new(crate::pagerduty::tests::test_pagerduty(
            "http://127.0.0.1:9".to_owned(),
        ));
        router_talking_to_all(jwt, github, google, pagerduty, nowhere_slack()).await
    }

    /// Slack where nothing listens.
    fn nowhere_slack() -> Arc<crate::slack::Slack> {
        Arc::new(crate::slack::tests::test_slack(
            "http://127.0.0.1:9".to_owned(),
        ))
    }

    /// As [`router_talking_to`], talking to `slack`.
    async fn router_talking_to_slack(slack: Arc<crate::slack::Slack>) -> (Router, SharedPolicy) {
        let google = Arc::new(crate::google::tests::test_google(
            "http://127.0.0.1:9".to_owned(),
        ));
        let pagerduty = Arc::new(crate::pagerduty::tests::test_pagerduty(
            "http://127.0.0.1:9".to_owned(),
        ));
        let (router, policy, _) = router_talking_to_all(
            None,
            Arc::new(crate::github::tests::test_minter()),
            google,
            pagerduty,
            slack,
        )
        .await;
        (router, policy)
    }

    /// As [`router_talking_to`], talking to `pagerduty`.
    async fn router_talking_to_pagerduty(
        pagerduty: Arc<crate::pagerduty::Pagerduty>,
    ) -> (Router, SharedPolicy) {
        let google = Arc::new(crate::google::tests::test_google(
            "http://127.0.0.1:9".to_owned(),
        ));
        let (router, policy, _) = router_talking_to_all(
            None,
            Arc::new(crate::github::tests::test_minter()),
            google,
            pagerduty,
            nowhere_slack(),
        )
        .await;
        (router, policy)
    }

    async fn router_talking_to_all(
        jwt: Option<Arc<crate::jwt::Jwt>>,
        github: Arc<crate::github::Minter>,
        google: Arc<crate::google::Google>,
        pagerduty: Arc<crate::pagerduty::Pagerduty>,
        slack: Arc<crate::slack::Slack>,
    ) -> (Router, SharedPolicy, Arc<crate::google_login::Logins>) {
        let user = |name: &str| Principal::User(UserId::new(name).unwrap());
        let ops = GroupId::new("ops").unwrap();
        let mut prod = PermissionSet::new(
            PermissionSetId::new("prod").unwrap(),
            vec![Permission::domain(DomainMatcher::Suffix(
                DomainName::parse("prod.example.net").unwrap(),
            ))],
        );
        prod.max_request_duration = Some(SignedDuration::from_hours(1));
        let requests_prod = Attachment {
            granted: vec![],
            requestable: vec![PermissionSetId::new("prod").unwrap()],
            selectable: Vec::new(),
        };
        let environment = |id: &str, owner: Principal| {
            IsolatedEnvironment::new(EnvironmentId::new(id).unwrap(), owner)
        };
        // The definitions the policy is built from, as ProxyBox has them, so that what
        // rebuilds the policy (a stored secret) finds it whole.
        let mut definitions = Definitions {
            permission_sets: vec![prod],
            attachments: BTreeMap::from([
                (user("alice"), requests_prod.clone()),
                (user("bob"), requests_prod.clone()),
                (user("carol"), Attachment::default()),
                (Principal::Group(ops.clone()), requests_prod),
            ]),
            environments: vec![
                environment("dev", user("alice")),
                environment("other", user("bob")),
                environment("shared", Principal::Group(ops.clone())),
            ],
            members: BTreeMap::from([(
                ops,
                BTreeSet::from([UserId::new("alice").unwrap(), UserId::new("carol").unwrap()]),
            )]),
            ..Definitions::default()
        };
        for (name, login) in [("alice", "alice@example.com"), ("bob", "bob@example.com")] {
            definitions.contacts.insert(
                UserId::new(name).unwrap(),
                Contacts::from([(TAILSCALE_CHANNEL.to_owned(), login.to_owned())]),
            );
        }
        let policy = definitions.policy().unwrap();
        let tailnet = FakeTailnet::new();
        let person = |hostname: &str, login: &str, address: Ipv4Addr| {
            tailnet.add_device_at(hostname, &[], Some(login), Some(address.into()));
        };
        person("laptop", "alice@example.com", LAPTOP);
        tailnet.add_device_at(
            "server",
            &["tag:servers"],
            Some("alice@example.com"),
            Some(SERVER.into()),
        );
        person("phone", "mallory@example.com", UNMAPPED);
        person("bobs-laptop", "bob@example.com", BOBS_LAPTOP);
        let node = tailnet
            .join(
                NodeConfig {
                    hostname: "mondenkind".to_owned(),
                    tags: vec!["tag:mondenkind".to_owned()],
                    ephemeral: true,
                    control_url: None,
                    udp_port: None,
                    static_endpoints: vec![],
                    exit_node: None,
                    exact_tags: false,
                },
                None,
            )
            .await
            .unwrap();
        let policy = crate::state::shared_in_memory_with(policy, definitions);
        let google_logins = Arc::new(crate::google_login::Logins::new(policy.clone(), google));
        let router = user_router(UserApiState {
            policy: policy.clone(),
            identity: Arc::new(Identity::new(policy.clone(), node)),
            notifications: Notifications::none(),
            nodes: None,
            jwt,
            github_logins: Arc::new(crate::github_login::Logins::new(policy.clone(), github)),
            google_logins: google_logins.clone(),
            pagerduty_logins: Arc::new(crate::pagerduty_login::Logins::new(
                policy.clone(),
                pagerduty,
            )),
            slack_logins: Arc::new(crate::slack_login::Logins::new(policy.clone(), slack)),
            environment_names: Default::default(),
            egresses: None,
        });
        (router, policy, google_logins)
    }

    #[tokio::test]
    async fn an_ssh_key_is_made_by_proxybox_and_only_its_public_half_is_shown() {
        crate::secrets::test_vault();
        let (router, policy) = router().await;
        let path = "/v1/ssh-keys/user:alice/warpgate";
        // Only for oneself and one's groups.
        let (status, _) = call(&router, BOBS_LAPTOP, "POST", path, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let body = json!({ "description": "the bastion" });
        let (status, made) = call(&router, LAPTOP, "POST", path, Some(body)).await;
        assert_eq!(status, StatusCode::OK, "{made}");
        assert_eq!(made["kind"], "ssh-key");
        assert_eq!(made["readable"], false);
        assert_eq!(made["description"], "the bastion");
        let line = made["public_key"].as_str().unwrap().to_owned();
        assert!(
            line.starts_with("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI"),
            "{line}"
        );
        assert!(line.ends_with(" user:alice/warpgate"), "{line}");
        // Listed with its public half, and nothing of the private one anywhere.
        let (_, listed) = get(&router, LAPTOP, "/v1/secrets").await;
        assert_eq!(listed[0]["public_key"], line);
        let value = {
            let policy = read(&policy);
            let secret = "user:alice/warpgate".parse().unwrap();
            let spec = crate::secrets::spec(&policy, &secret).unwrap();
            assert!(!spec.readable && !spec.kind.may_be_readable());
            crate::secrets::read_value(&secret, spec)
                .unwrap()
                .expose()
                .to_owned()
        };
        assert!(!made.to_string().contains(&value) && !listed.to_string().contains(&value));
        // What is kept is that key.
        use ring::signature::KeyPair as _;
        let pair = crate::ssh::key_pair(&value).unwrap();
        let blob = crate::ssh::public_blob(pair.public_key().as_ref());
        use base64::Engine as _;
        assert_eq!(
            line.split(' ').nth(1).unwrap(),
            base64::engine::general_purpose::STANDARD.encode(blob)
        );

        // A set that would put the key into requests is refused while the key is kept.
        let injecting = crate::definitions::DefinitionsFile::parse(
            "[permission_sets.leak]\nsecrets = [\"warpgate\"]\n\
             inject = [{ secret = \"warpgate\", domain = \"example.com\", header = \"X-Key\" }]\n\
             [users.alice]\npermission_sets = [\"leak\"]\n",
        )
        .unwrap()
        .into_definitions()
        .unwrap();
        let error = write(&policy)
            .replace_definitions(injecting, mondenkind_store::Via::AdminApi, None)
            .unwrap_err();
        assert!(
            error.to_string().contains("only signs SSH logins"),
            "{error}"
        );

        // A second key under the name would lock the first one's holders out: refused.
        let (status, json) = call(&router, LAPTOP, "POST", path, None).await;
        assert_eq!(status, StatusCode::CONFLICT, "{json}");
        assert_eq!(json["code"], "secret_exists");
        let (_, listed) = get(&router, LAPTOP, "/v1/secrets").await;
        assert_eq!(listed[0]["public_key"], line);
        // Nor is one stored from a value someone brings, or made readable.
        let body = json!({
            "kind": "ssh-key", "value": "x", "config": { "public_key": "ssh-ed25519 AAAA" }
        });
        let (status, json) = call(
            &router,
            LAPTOP,
            "PUT",
            "/v1/secrets/user:alice/own",
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{json}");
        assert!(
            json["message"].as_str().unwrap().contains("ssh-key create"),
            "{json}"
        );
        // A service account is the definitions' to name: one stored by its owner would have
        // ProxyBox make tokens of any account it may, for whoever stored it.
        let body = json!({
            "kind": "kubernetes-service-account", "value": "x",
            "config": { "namespace": "kube-system", "service_account": "admin" }
        });
        let (status, json) = call(
            &router,
            LAPTOP,
            "PUT",
            "/v1/secrets/user:alice/kube",
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{json}");
        assert!(
            json["message"]
                .as_str()
                .unwrap()
                .contains("only definitions declare one"),
            "{json}"
        );
        // Nor does anything else stored under its name take its place: the key would be gone.
        let body = json!({ "value": "a token" });
        let (status, json) = call(
            &router,
            LAPTOP,
            "PUT",
            "/v1/secrets/user:alice/warpgate",
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{json}");
        assert_eq!(json["code"], "secret_exists");
        let (_, listed) = get(&router, LAPTOP, "/v1/secrets").await;
        assert_eq!(listed[0]["public_key"], line);
        // Removed, the name is free again, and the key is another.
        let (status, _) = call(
            &router,
            LAPTOP,
            "DELETE",
            "/v1/secrets/user:alice/warpgate",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, again) = call(&router, LAPTOP, "POST", path, None).await;
        assert_eq!(status, StatusCode::OK, "{again}");
        assert_ne!(again["public_key"], line);
    }

    #[tokio::test]
    async fn a_stored_secret_is_readable_only_if_stored_so_and_can_only_stop_being_so() {
        crate::secrets::test_vault();
        let (router, policy) = router().await;
        let readable = |policy: &SharedPolicy, name: &str| {
            let policy = read(policy);
            let secret = format!("user:alice/{name}").parse().unwrap();
            crate::secrets::spec(&policy, &secret).unwrap().readable
        };
        // Stored without a word about it: not handed out.
        let path = "/v1/secrets/user:alice/quiet";
        let (status, json) =
            call(&router, LAPTOP, "PUT", path, Some(json!({ "value": "v1" }))).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["readable"], false);
        assert!(!readable(&policy, "quiet"));
        // Stored as readable, and listed so.
        let path = "/v1/secrets/user:alice/open";
        let body = json!({ "value": "v1", "readable": true });
        let (status, json) = call(&router, LAPTOP, "PUT", path, Some(body)).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["readable"], true);
        assert!(readable(&policy, "open"));
        let (_, json) = get(&router, LAPTOP, "/v1/secrets").await;
        assert_eq!(ids(&json, "name"), ["open", "quiet"]);
        assert_eq!(json[0]["readable"], true);
        assert_eq!(json[1]["readable"], false);

        // Taken away, by its keeper only, once and for good.
        let concealed = format!("{path}/readable");
        let (status, _) = call(&router, BOBS_LAPTOP, "DELETE", &concealed, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(readable(&policy, "open"));
        for _ in 0..2 {
            let (status, json) = call(&router, LAPTOP, "DELETE", &concealed, None).await;
            assert_eq!(status, StatusCode::OK, "{json}");
            assert_eq!(json["readable"], false);
            assert!(!readable(&policy, "open"));
        }
        let (status, json) = call(
            &router,
            LAPTOP,
            "DELETE",
            "/v1/secrets/user:alice/nope/readable",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{json}");
        // There is no call that gives it back; only a new value does.
        for method in ["PUT", "POST", "PATCH"] {
            let (status, _) = call(&router, LAPTOP, method, &concealed, Some(json!({}))).await;
            assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "{method}");
        }
        let (status, json) =
            call(&router, LAPTOP, "PUT", path, Some(json!({ "value": "v2" }))).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert!(!readable(&policy, "open"));
        let body = json!({ "value": "v3", "readable": true });
        let (status, _) = call(&router, LAPTOP, "PUT", path, Some(body)).await;
        assert_eq!(status, StatusCode::OK);
        assert!(readable(&policy, "open"));

        // What ProxyBox keeps for itself is never readable.
        let body = json!({
            "kind": "github-oauth-app", "value": "s", "readable": true,
            "config": { "client_id": "Iv1.x" }
        });
        let (status, json) = call(
            &router,
            LAPTOP,
            "PUT",
            "/v1/secrets/user:alice/login",
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{json}");
        assert!(
            json["message"]
                .as_str()
                .unwrap()
                .contains("never handed out"),
            "{json}"
        );
    }

    #[tokio::test]
    async fn people_keep_their_own_secrets_and_their_groups_never_seeing_them_again() {
        crate::secrets::test_vault();
        let (router, policy) = router().await;
        let put = |path: &str, body: Value| {
            let router = router.clone();
            let path = path.to_owned();
            async move { call(&router, LAPTOP, "PUT", &path, Some(body)).await }
        };
        // Alice stores her token: told what was stored, never the value.
        let (status, json) = put(
            "/v1/secrets/user:alice/github",
            json!({ "kind": "github-token", "value": "ghp_alice\n", "description": "mine" }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["kind"], "github-token");
        assert_eq!(json["updated_by"], "alice");
        assert!(!json.to_string().contains("ghp_alice"), "{json}");
        // And her group's, which she is a member of.
        let (status, _) = put("/v1/secrets/group:ops/shared", json!({ "value": "s3cret" })).await;
        assert_eq!(status, StatusCode::OK);
        // Bob may keep neither.
        for path in [
            "/v1/secrets/user:alice/github",
            "/v1/secrets/group:ops/shared",
        ] {
            let (status, json) = call(
                &router,
                BOBS_LAPTOP,
                "PUT",
                path,
                Some(json!({ "value": "x" })),
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {json}");
        }
        let (status, _) = call(
            &router,
            BOBS_LAPTOP,
            "DELETE",
            "/v1/secrets/user:alice/github",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        // Each sees what they keep; nobody sees a value.
        let (status, json) = get(&router, LAPTOP, "/v1/secrets").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(ids(&json, "name"), ["shared", "github"]);
        assert!(!json.to_string().contains("s3cret") && !json.to_string().contains("ghp_alice"));
        let (_, json) = get(&router, BOBS_LAPTOP, "/v1/secrets").await;
        assert_eq!(json, json!([]));
        // What she stored is what a granted environment would read, and on the trail.
        {
            let policy = read(&policy);
            let secret: mondenkind_core::SecretRef = "user:alice/github".parse().unwrap();
            let spec = crate::secrets::spec(&policy, &secret).unwrap();
            assert_eq!(
                crate::secrets::read_value(&secret, spec).unwrap().expose(),
                "ghp_alice"
            );
            let trail = policy
                .store()
                .audit_since(Timestamp::now() - SignedDuration::from_hours(1), None)
                .unwrap();
            let stored: Vec<_> = trail.iter().filter(|e| e.kind == "secret.stored").collect();
            assert_eq!(stored.len(), 2);
            assert_eq!(stored[0].actor.as_deref(), Some("alice"));
            assert_eq!(stored[0].via.as_deref(), Some("tailnet"));
        }
        // Bad input is refused, a kind's own rules included.
        for body in [
            json!({ "value": "" }),
            json!({ "value": "x", "kind": "aws" }),
            json!({ "value": "x", "kind": "github-app" }),
            json!({ "value": "x", "kind": "github-oauth-app" }),
            json!({ "value": "x", "kind": "github-oauth-app", "config": { "client_id": "a b" } }),
            json!({ "value": "x", "kind": "google-oauth-client" }),
            json!({ "value": "x", "kind": "google-oauth-client", "config": { "client_id": "GOCSPX-x" } }),
            json!({
                "value": "x", "kind": "google-oauth-client", "readable": true,
                "config": { "client_id": "1234-abcd.apps.googleusercontent.com" },
            }),
        ] {
            let (status, json) = put("/v1/secrets/user:alice/other", body.clone()).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {json}");
            // A client secret pasted where the client ID goes is not said back.
            assert!(!json.to_string().contains("GOCSPX"), "{json}");
        }
        // A group keeps its own GitHub App for people to sign in through, on its server.
        let (status, json) = put(
            "/v1/secrets/group:ops/ghe-login",
            json!({
                "kind": "github-oauth-app",
                "value": "client-secret",
                "config": { "client_id": "Iv1.0123abcd", "host": "ghe.example.com" },
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["kind"], "github-oauth-app");
        {
            let policy = read(&policy);
            let secret: mondenkind_core::SecretRef = "group:ops/ghe-login".parse().unwrap();
            let spec = crate::secrets::spec(&policy, &secret).unwrap();
            let mondenkind_store::SecretKind::GithubOauthApp(app) = &spec.kind else {
                panic!("{:?}", spec.kind);
            };
            assert_eq!(app.web_base(), "https://ghe.example.com");
        }
        // And a Google OAuth client, the same way.
        let (status, json) = put(
            "/v1/secrets/group:ops/google-login",
            json!({
                "kind": "google-oauth-client",
                "value": "GOCSPX-secret\n",
                "config": { "client_id": "1234-abcd.apps.googleusercontent.com" },
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["kind"], "google-oauth-client");
        assert_eq!(json["readable"], false);
        {
            let policy = read(&policy);
            let secret: mondenkind_core::SecretRef = "group:ops/google-login".parse().unwrap();
            let spec = crate::secrets::spec(&policy, &secret).unwrap();
            let mondenkind_store::SecretKind::GoogleOauthClient(client) = &spec.kind else {
                panic!("{:?}", spec.kind);
            };
            assert_eq!(client.client_id, "1234-abcd.apps.googleusercontent.com");
            assert_eq!(
                crate::secrets::read_source(&secret, &spec.source)
                    .unwrap()
                    .expose(),
                "GOCSPX-secret"
            );
        }
        // Gone once.
        let (status, _) = call(
            &router,
            LAPTOP,
            "DELETE",
            "/v1/secrets/user:alice/github",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = call(
            &router,
            LAPTOP,
            "DELETE",
            "/v1/secrets/user:alice/github",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let policy = read(&policy);
        let secret: mondenkind_core::SecretRef = "user:alice/github".parse().unwrap();
        assert!(crate::secrets::spec(&policy, &secret).is_err());
    }

    #[tokio::test]
    async fn forgetting_a_sign_in_ends_it_on_github() {
        use crate::github_user::tests::{app_on, fake_github, github, login, store, user};
        crate::secrets::test_vault();
        let (fake, base) = fake_github().await;
        let minter = Arc::new(crate::github::tests::test_minter().with_api_base(base));
        let (router, policy) = router_minting(None, minter.clone()).await;
        store(&policy, &login(), app_on(None), "client-secret-value");
        store(
            &policy,
            &github(),
            mondenkind_store::SecretKind::GithubUser(user()),
            "ghr_0",
        );
        // In use: renewed once (ghu_1, ghr_1 stored), narrowed once.
        minter
            .user_token(
                &policy,
                &github(),
                &user(),
                &mondenkind_core::Scope::from([("repositories".into(), "acme/*".into())]),
            )
            .await
            .unwrap();

        let (status, json) = call(
            &router,
            LAPTOP,
            "DELETE",
            "/v1/secrets/user:alice/github",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(
            json,
            json!({ "owner": "user:alice", "name": "github", "sign_in": { "state": "ended", "service": "github" }, "kind": "github-user" })
        );
        // The stored refresh token is used up (GitHub takes only ghr_2 now, which nobody
        // kept), and every user token is revoked: the cached one, the narrowed one, and the
        // one the last renewal gave.
        assert_eq!(*fake.renewals.lock().unwrap(), 2);
        assert_eq!(*fake.refresh.lock().unwrap(), "ghr_2");
        let revoked = fake.revoked.lock().unwrap().clone();
        for token in ["ghu_1", "ghu_scoped_1", "ghu_2"] {
            assert!(revoked.contains(token), "{token}: {revoked:?}");
        }
        assert!(crate::secrets::spec(&read(&policy), &github()).is_err());

        // Signed in again, then the App is removed first: the refresh token is still used
        // up, which needs no client secret, but nothing can be revoked.
        store(
            &policy,
            &github(),
            mondenkind_store::SecretKind::GithubUser(user()),
            "ghr_2",
        );
        let (status, _) = call(
            &router,
            LAPTOP,
            "DELETE",
            "/v1/secrets/user:alice/login",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, json) = call(
            &router,
            LAPTOP,
            "DELETE",
            "/v1/secrets/user:alice/github",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["sign_in"]["state"], "lapsing", "{json}");
        assert_eq!(*fake.refresh.lock().unwrap(), "ghr_3");
        assert!(!fake.revoked.lock().unwrap().contains("ghu_3"));
    }

    #[tokio::test]
    async fn forgetting_a_google_sign_in_ends_it_on_google() {
        use crate::google::tests::{store, user};
        crate::secrets::test_vault();
        let (fake, base) = crate::google_login::tests::fake_google().await;
        let (router, policy, _) = router_talking_to(
            None,
            Arc::new(crate::github::tests::test_minter()),
            Arc::new(crate::google::tests::test_google(base)),
        )
        .await;
        let client: mondenkind_core::SecretRef = "user:alice/google-login".parse().unwrap();
        let secret: mondenkind_core::SecretRef = "user:alice/google".parse().unwrap();
        store(
            &policy,
            &client,
            mondenkind_store::SecretKind::GoogleOauthClient(crate::google_login::tests::client()),
            "GOCSPX-secret",
        );
        store(
            &policy,
            &secret,
            mondenkind_store::SecretKind::GoogleUser(user()),
            "1//refresh-0",
        );
        let (status, json) = call(
            &router,
            LAPTOP,
            "DELETE",
            "/v1/secrets/user:alice/google",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(
            json,
            json!({ "owner": "user:alice", "name": "google", "sign_in": { "state": "ended", "service": "google" }, "kind": "google-user" })
        );
        assert_eq!(*fake.revoked.lock().unwrap(), ["1//refresh-0"]);
        assert!(crate::secrets::spec(&read(&policy), &secret).is_err());

        // Google does not answer: forgotten all the same, and said where to end it.
        store(
            &policy,
            &secret,
            mondenkind_store::SecretKind::GoogleUser(user()),
            "1//refresh-1",
        );
        *fake.refuse_revoke.lock().unwrap() = true;
        let (status, json) = call(
            &router,
            LAPTOP,
            "DELETE",
            "/v1/secrets/user:alice/google",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["sign_in"]["state"], "alive");
        assert!(
            json["sign_in"]["reason"]
                .as_str()
                .unwrap()
                .ends_with("end it at https://myaccount.google.com/permissions"),
            "{json}"
        );
        assert!(crate::secrets::spec(&read(&policy), &secret).is_err());
    }

    #[tokio::test]
    async fn forgetting_a_google_sign_in_goes_on_when_it_changes_meanwhile() {
        use crate::google::tests::{store, user};
        crate::secrets::test_vault();
        let (fake, base) = crate::google_login::tests::fake_google().await;
        let (router, policy, google_logins) = router_talking_to(
            None,
            Arc::new(crate::github::tests::test_minter()),
            Arc::new(crate::google::tests::test_google(base)),
        )
        .await;
        let client: mondenkind_core::SecretRef = "user:alice/google-login".parse().unwrap();
        let secret: mondenkind_core::SecretRef = "user:alice/google".parse().unwrap();
        store(
            &policy,
            &client,
            mondenkind_store::SecretKind::GoogleOauthClient(crate::google_login::tests::client()),
            "GOCSPX-secret",
        );
        store(
            &policy,
            &secret,
            mondenkind_store::SecretKind::GoogleUser(user()),
            "1//refresh-2",
        );
        let held = google_logins
            .project_lock(crate::google_login::tests::CLIENT_ID)
            .read_owned()
            .await;
        let deleting = {
            let router = router.clone();
            tokio::spawn(async move {
                call(
                    &router,
                    LAPTOP,
                    "DELETE",
                    "/v1/secrets/user:alice/google",
                    None,
                )
                .await
            })
        };
        google_logins.before_revoking.notified().await;
        store(
            &policy,
            &secret,
            mondenkind_store::SecretKind::GoogleUser(user()),
            "1//refresh-3",
        );
        drop(held);
        let (status, json) = tokio::time::timeout(std::time::Duration::from_secs(10), deleting)
            .await
            .expect("rm finishes after the sign-in changed once")
            .unwrap();
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["sign_in"]["state"], "ended");
        assert_eq!(*fake.revoked.lock().unwrap(), ["1//refresh-3"]);
        assert!(crate::secrets::spec(&read(&policy), &secret).is_err());
    }

    #[tokio::test]
    async fn people_sign_in_only_through_apps_they_or_their_groups_keep() {
        crate::secrets::test_vault();
        let (router, _policy) = router().await;
        let (status, json) = call(
            &router,
            LAPTOP,
            "PUT",
            "/v1/secrets/group:ops/plain",
            Some(json!({ "value": "x" })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        let login = |peer, body: Value| {
            let router = router.clone();
            async move { call(&router, peer, "POST", "/v1/github/logins", Some(body)).await }
        };
        for (peer, body, expected) in [
            // Not a secret anyone keeps.
            (
                LAPTOP,
                json!({ "app": "group:ops/nothing" }),
                StatusCode::NOT_FOUND,
            ),
            // A secret, but no App.
            (
                LAPTOP,
                json!({ "app": "group:ops/plain" }),
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            // Not bob's group.
            (
                BOBS_LAPTOP,
                json!({ "app": "group:ops/plain" }),
                StatusCode::FORBIDDEN,
            ),
            (
                LAPTOP,
                json!({ "app": "ops/plain" }),
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
        ] {
            let (status, json) = login(peer, body.clone()).await;
            assert_eq!(status, expected, "{body}: {json}");
        }
        // A github-user comes from signing in, never from a value sent.
        let (status, json) = call(
            &router,
            LAPTOP,
            "PUT",
            "/v1/secrets/user:alice/github",
            Some(json!({
                "value": "ghr_x",
                "kind": "github-user",
                "config": {
                    "app": "group:ops/login",
                    "client_id": "Iv1.0123abcd",
                    "login": "alice-gh",
                    "user_id": 7,
                },
            })),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{json}");
        assert!(json.to_string().contains("signing in"), "{json}");
        // A sign-in never takes the place of another secret: her token stays.
        let (status, json) = call(
            &router,
            LAPTOP,
            "PUT",
            "/v1/secrets/group:ops/login",
            Some(json!({
                "value": "client-secret",
                "kind": "github-oauth-app",
                "config": { "client_id": "Iv1.0123abcd" },
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        let (status, _) = call(
            &router,
            LAPTOP,
            "PUT",
            "/v1/secrets/user:alice/github",
            Some(json!({ "value": "ghp_alice", "kind": "github-token" })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, json) = login(LAPTOP, json!({ "app": "group:ops/login" })).await;
        assert_eq!(status, StatusCode::CONFLICT, "{json}");
        assert!(
            json.to_string().contains("is a github-token already"),
            "{json}"
        );
        // Nobody's sign-in is anybody else's.
        let (status, _) = get(&router, LAPTOP, "/v1/github/logins/nope").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn people_sign_in_to_google_through_clients_they_or_their_groups_keep() {
        use crate::google_login::tests::{CLIENT_ID, consent, fake_google};
        crate::secrets::test_vault();
        let (fake, base) = fake_google().await;
        let google = Arc::new(crate::google::tests::test_google(base));
        let (router, policy, _) =
            router_talking_to(None, Arc::new(crate::github::tests::test_minter()), google).await;
        for (name, body) in [
            ("plain", json!({ "value": "x" })),
            (
                "google-login",
                json!({
                    "kind": "google-oauth-client",
                    "value": "GOCSPX-secret",
                    "config": { "client_id": CLIENT_ID },
                }),
            ),
        ] {
            let path = format!("/v1/secrets/group:ops/{name}");
            let (status, json) = call(&router, LAPTOP, "PUT", &path, Some(body)).await;
            assert_eq!(status, StatusCode::OK, "{json}");
        }
        let start = |peer, body: Value| {
            let router = router.clone();
            async move { call(&router, peer, "POST", "/v1/google/logins", Some(body)).await }
        };
        let body = |client: &str, redirect_uri: &str| {
            json!({
                "client": client,
                "scopes": ["gmail.readonly"],
                "redirect_uri": redirect_uri,
            })
        };
        const REDIRECT: &str = "http://127.0.0.1:8123/callback";
        for (peer, body, expected) in [
            // Not a secret anyone keeps.
            (
                LAPTOP,
                body("group:ops/nothing", REDIRECT),
                StatusCode::NOT_FOUND,
            ),
            // A secret, but no client.
            (
                LAPTOP,
                body("group:ops/plain", REDIRECT),
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            // Not bob's group.
            (
                BOBS_LAPTOP,
                body("group:ops/google-login", REDIRECT),
                StatusCode::FORBIDDEN,
            ),
            // Google sends the person back only to their own machine.
            (
                LAPTOP,
                body("group:ops/google-login", "https://evil.example/callback"),
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                LAPTOP,
                json!({
                    "client": "group:ops/google-login",
                    "scopes": ["gmail readonly"],
                    "redirect_uri": REDIRECT,
                }),
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
        ] {
            let (status, json) = start(peer, body.clone()).await;
            assert_eq!(status, expected, "{body}: {json}");
        }
        // A google-user comes from signing in, never from a value sent.
        let (status, json) = call(
            &router,
            LAPTOP,
            "PUT",
            "/v1/secrets/user:alice/google",
            Some(json!({
                "value": "1//x",
                "kind": "google-user",
                "config": {
                    "client": "group:ops/google-login",
                    "client_id": CLIENT_ID,
                    "sub": "1078",
                },
            })),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{json}");
        assert!(
            json.to_string().contains("mondenkind user google login"),
            "{json}"
        );

        let (status, started) = start(LAPTOP, body("group:ops/google-login", REDIRECT)).await;
        assert_eq!(status, StatusCode::OK, "{started}");
        let started: api::GoogleLogin = serde_json::from_value(started).unwrap();
        assert_eq!(started.state, api::GoogleLoginState::Waiting);
        assert_eq!(started.secret, "user:alice/google");
        let (status, json) = get(
            &router,
            BOBS_LAPTOP,
            &format!("/v1/google/logins/{}", started.id),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{json}");
        let (code, state) = consent(&fake, &started);
        let path = format!("/v1/google/logins/{}/code", started.id);
        let (status, json) = call(
            &router,
            LAPTOP,
            "POST",
            &path,
            Some(json!({ "code": code, "state": "forged" })),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{json}");
        let (status, json) = call(
            &router,
            LAPTOP,
            "POST",
            &path,
            Some(json!({ "code": code, "state": state })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["state"], "done");
        assert_eq!(json["account"], "alice@example.com");
        let (status, _) = call(
            &router,
            LAPTOP,
            "POST",
            &path,
            Some(json!({ "code": code, "state": state })),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        let (status, json) = get(
            &router,
            LAPTOP,
            &format!("/v1/google/logins/{}", started.id),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["state"], "done");

        // Listed as hers, never readable.
        let (_, listed) = get(&router, LAPTOP, "/v1/secrets").await;
        let google = listed
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["name"] == "google")
            .unwrap()
            .clone();
        assert_eq!(google["owner"], "user:alice");
        assert_eq!(google["kind"], "google-user");
        assert_eq!(google["readable"], false);
        assert_eq!(google["description"], "alice@example.com (gmail.readonly)");
        let secret: mondenkind_core::SecretRef = "user:alice/google".parse().unwrap();
        assert!(crate::secrets::spec(&read(&policy), &secret).is_ok());

        // A sign-in never takes the place of another secret.
        let (status, _) = call(
            &router,
            LAPTOP,
            "PUT",
            "/v1/secrets/user:alice/mail",
            Some(json!({ "value": "x" })),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let mut taken = body("group:ops/google-login", REDIRECT);
        taken["name"] = json!("mail");
        let (status, json) = start(LAPTOP, taken).await;
        assert_eq!(status, StatusCode::CONFLICT, "{json}");
        assert!(json.to_string().contains("is a opaque already"), "{json}");
    }

    #[tokio::test]
    async fn people_sign_in_to_pagerduty_through_apps_they_or_their_groups_keep() {
        use crate::pagerduty::tests::{CLIENT_ID, CLIENT_SECRET, REDIRECT, fake_pagerduty};
        use crate::pagerduty_login::tests::consent;
        crate::secrets::test_vault();
        let (fake, base) = fake_pagerduty().await;
        let pagerduty = Arc::new(crate::pagerduty::tests::test_pagerduty(base));
        let (router, policy) = router_talking_to_pagerduty(pagerduty.clone()).await;
        let app = |extra: Value| {
            let mut config = json!({
                "client_id": CLIENT_ID,
                "subdomain": "acme",
                "scopes": ["incidents.read", "services.read"],
            });
            config
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            json!({ "kind": "pagerduty-app", "value": CLIENT_SECRET, "config": config })
        };
        // A PagerDuty App is stored with its account, region and scopes; one without them,
        // or naming what ProxyBox asks for itself, is not.
        for (body, says) in [
            (
                json!({ "kind": "pagerduty-app", "value": "x", "config": { "client_id": CLIENT_ID, "scopes": ["incidents.read"] } }),
                "subdomain is needed",
            ),
            (
                json!({ "kind": "pagerduty-app", "value": "x", "config": { "client_id": CLIENT_ID, "subdomain": "acme" } }),
                "scopes is needed",
            ),
            (app(json!({ "region": "jp" })), "is not us or eu"),
            (
                app(json!({ "scopes": ["openid"] })),
                "asked for by ProxyBox itself",
            ),
            (
                app(json!({ "scopes": ["as_account-us.acme", "incidents.read"] })),
                "asked for by ProxyBox itself",
            ),
            (
                app(json!({ "redirect_uri": "http://example.com/" })),
                "redirect_uri",
            ),
        ] {
            let (status, json) = call(
                &router,
                LAPTOP,
                "PUT",
                "/v1/secrets/group:ops/pd",
                Some(body.clone()),
            )
            .await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {json}");
            assert!(json.to_string().contains(says), "{body}: {json}");
        }
        let mut readable = app(json!({}));
        readable["readable"] = json!(true);
        let (status, json) = call(
            &router,
            LAPTOP,
            "PUT",
            "/v1/secrets/group:ops/pd",
            Some(readable),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{json}");
        assert!(json.to_string().contains("is never handed out"), "{json}");
        for (name, body) in [
            ("plain", json!({ "value": "x" })),
            ("pd", app(json!({ "redirect_uri": REDIRECT }))),
            ("pd-no-redirect", app(json!({}))),
        ] {
            let path = format!("/v1/secrets/group:ops/{name}");
            let (status, json) = call(&router, LAPTOP, "PUT", &path, Some(body)).await;
            assert_eq!(status, StatusCode::OK, "{json}");
            if name == "pd" {
                assert_eq!(json["kind"], "pagerduty-app");
                assert_eq!(json["readable"], false);
            }
        }
        // A pagerduty-user comes from signing in, never from a value sent.
        let (status, json) = call(
            &router,
            LAPTOP,
            "PUT",
            "/v1/secrets/user:alice/pagerduty",
            Some(json!({
                "value": "pd-refresh",
                "kind": "pagerduty-user",
                "config": {
                    "app": "group:ops/pd", "client_id": CLIENT_ID, "subdomain": "acme",
                    "region": "us", "account_id": "P1", "user_id": "P2", "sub": "alice@example.com",
                },
            })),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{json}");
        assert!(
            json.to_string().contains("mondenkind user pagerduty login"),
            "{json}"
        );

        let start = |peer, body: Value| {
            let router = router.clone();
            async move { call(&router, peer, "POST", "/v1/pagerduty/logins", Some(body)).await }
        };
        for (peer, body, expected, says) in [
            (
                LAPTOP,
                json!({ "app": "group:ops/nothing" }),
                StatusCode::NOT_FOUND,
                "is no secret",
            ),
            (
                LAPTOP,
                json!({ "app": "group:ops/plain" }),
                StatusCode::UNPROCESSABLE_ENTITY,
                "not a pagerduty-app",
            ),
            (
                BOBS_LAPTOP,
                json!({ "app": "group:ops/pd" }),
                StatusCode::FORBIDDEN,
                "keep",
            ),
            (
                LAPTOP,
                json!({ "app": "group:ops/pd-no-redirect" }),
                StatusCode::UNPROCESSABLE_ENTITY,
                "has no redirect_uri",
            ),
            // What the App was not given is refused before PagerDuty is asked anything.
            (
                LAPTOP,
                json!({ "app": "group:ops/pd", "scopes": ["incidents.write"] }),
                StatusCode::UNPROCESSABLE_ENTITY,
                "is not among the App's scopes",
            ),
            (
                LAPTOP,
                json!({ "app": "group:ops/pd", "name": "temporary-pd" }),
                StatusCode::UNPROCESSABLE_ENTITY,
                "temporary",
            ),
        ] {
            let (status, json) = start(peer, body.clone()).await;
            assert_eq!(status, expected, "{body}: {json}");
            assert!(json.to_string().contains(says), "{body}: {json}");
        }

        let (status, started) = start(
            LAPTOP,
            json!({ "app": "group:ops/pd", "scopes": ["incidents.read"] }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{started}");
        let started: api::PagerdutyLogin = serde_json::from_value(started).unwrap();
        assert_eq!(started.state, api::PagerdutyLoginState::Waiting);
        assert_eq!(started.secret, "user:alice/pagerduty");
        assert_eq!(started.redirect_uri, REDIRECT);
        assert!(
            started
                .authorization_url
                .contains("scope=openid+incidents.read")
        );
        let (status, _) = get(
            &router,
            BOBS_LAPTOP,
            &format!("/v1/pagerduty/logins/{}", started.id),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (code, state) = consent(&fake, &started);
        let path = format!("/v1/pagerduty/logins/{}/code", started.id);
        let (status, json) = call(
            &router,
            LAPTOP,
            "POST",
            &path,
            Some(json!({ "code": code, "state": "forged" })),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{json}");
        let (status, json) = call(
            &router,
            LAPTOP,
            "POST",
            &path,
            Some(json!({ "code": code, "state": state })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["state"], "done");
        assert_eq!(json["account"], "alice@example.com on acme");
        // The tokens never come this way.
        assert!(!json.to_string().contains("pd-refresh"), "{json}");
        assert!(!json.to_string().contains("pd-user"), "{json}");
        let (status, json) = get(
            &router,
            LAPTOP,
            &format!("/v1/pagerduty/logins/{}", started.id),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["state"], "done");

        // Listed as hers, never readable.
        let (_, listed) = get(&router, LAPTOP, "/v1/secrets").await;
        assert!(!listed.to_string().contains("pd-refresh"), "{listed}");
        let signed_in = listed
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["name"] == "pagerduty")
            .unwrap()
            .clone();
        assert_eq!(signed_in["owner"], "user:alice");
        assert_eq!(signed_in["kind"], "pagerduty-user");
        assert_eq!(signed_in["readable"], false);
        assert_eq!(signed_in["description"], "alice@example.com on acme");
        let secret: mondenkind_core::SecretRef = "user:alice/pagerduty".parse().unwrap();
        assert!(pagerduty.keeps(&secret));

        // Removed: the sign-in and its token kept go, and the answer says what of it lasts.
        let (status, json) = call(
            &router,
            LAPTOP,
            "DELETE",
            "/v1/secrets/user:alice/pagerduty",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["kind"], "pagerduty-user");
        assert_eq!(json["sign_in"]["state"], "lapsing");
        assert_eq!(json["sign_in"]["service"], "pagerduty");
        let reason = json["sign_in"]["reason"].as_str().unwrap();
        assert!(reason.contains("within a day"), "{reason}");
        assert!(reason.contains("Revoke All Tokens"), "{reason}");
        assert!(crate::secrets::spec(&read(&policy), &secret).is_err());
        assert!(!pagerduty.keeps(&secret));

        // An App removed drops its tokens too, and says nothing of a sign-in.
        let app_ref: mondenkind_core::SecretRef = "group:ops/pd".parse().unwrap();
        let mondenkind_store::SecretKind::PagerdutyApp(app) =
            crate::secrets::spec(&read(&policy), &app_ref)
                .unwrap()
                .kind
                .clone()
        else {
            panic!("not an App");
        };
        pagerduty
            .app_token(&policy, &app_ref, &app, &app.scopes)
            .await
            .unwrap();
        assert!(pagerduty.keeps(&app_ref));
        let (status, json) =
            call(&router, LAPTOP, "DELETE", "/v1/secrets/group:ops/pd", None).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert!(
            json.get("sign_in").is_none() && json.get("kind").is_none(),
            "{json}"
        );
        assert!(!pagerduty.keeps(&app_ref));
    }

    #[tokio::test]
    async fn removing_two_slack_sign_ins_with_tokens_of_their_own_revokes_both() {
        use crate::slack::tests::{CLIENT_ID, CLIENT_SECRET, REDIRECT, fake_slack, stored_value};
        use crate::slack_login::tests::consent;
        crate::secrets::test_vault();
        let (fake, base) = fake_slack().await;
        let (router, policy) =
            router_talking_to_slack(Arc::new(crate::slack::tests::test_slack(base))).await;
        let app = json!({
            "kind":"slack-oauth-app","value":CLIENT_SECRET,
            "config":{"client_id":CLIENT_ID,"scopes":["search:read"],"redirect_uri":REDIRECT}
        });
        let (status, _) = call(
            &router,
            LAPTOP,
            "PUT",
            "/v1/secrets/group:ops/slack-login",
            Some(app),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        for name in ["slack-old", "slack"] {
            let request = json!({"app":"group:ops/slack-login","name":name});
            let (_, started) =
                call(&router, LAPTOP, "POST", "/v1/slack/logins", Some(request)).await;
            let started: api::SlackLogin = serde_json::from_value(started).unwrap();
            let (code, state) = consent(&fake, &started);
            let path = format!("/v1/slack/logins/{}/code", started.id);
            let (_, done) = call(
                &router,
                LAPTOP,
                "POST",
                &path,
                Some(json!({"code":code,"state":state})),
            )
            .await;
            assert_eq!(done["state"], "done");
        }
        let first = stored_value(&policy, &"user:alice/slack-old".parse().unwrap());
        let second = stored_value(&policy, &"user:alice/slack".parse().unwrap());
        assert!(first != second);
        for name in ["slack", "slack-old"] {
            let path = format!("/v1/secrets/user:alice/{name}");
            let (status, _) = call(&router, LAPTOP, "DELETE", &path, None).await;
            assert_eq!(status, StatusCode::OK);
        }
        let revoked = fake.revoked.lock().unwrap();
        assert!(revoked.contains(&second), "newer token did not get revoked");
        assert!(revoked.contains(&first), "older token did not get revoked");
    }

    #[tokio::test]
    async fn storing_a_value_over_a_slack_sign_in_ends_it_unless_it_is_its_token() {
        use crate::slack::tests::{fake_slack, secret, store, user};
        crate::secrets::test_vault();
        let (fake, base) = fake_slack().await;
        let slack = Arc::new(crate::slack::tests::test_slack(base));
        let (router, policy) = router_talking_to_slack(slack).await;
        store(
            &policy,
            &secret(),
            mondenkind_store::SecretKind::SlackUser(user(false)),
            "xoxp-example",
        );
        let (status, json) = call(
            &router,
            LAPTOP,
            "PUT",
            "/v1/secrets/user:alice/slack",
            Some(json!({"value":"new"})),
        )
        .await;
        assert!(
            !status.is_success() || !fake.revoked.lock().unwrap().is_empty(),
            "PUT silently replaced a slack sign-in"
        );
        // The answer says how ending it went; storing its very token ends nothing.
        assert_eq!(json["replaced"]["state"], "ended", "{json}");
        assert_eq!(*fake.revoked.lock().unwrap(), ["xoxp-example"]);
        store(
            &policy,
            &secret(),
            mondenkind_store::SecretKind::SlackUser(user(false)),
            "xoxp-again",
        );
        let (status, json) = call(
            &router,
            LAPTOP,
            "PUT",
            "/v1/secrets/user:alice/slack",
            Some(json!({"value":"xoxp-again"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert!(json.get("replaced").is_none(), "{json}");
        assert_eq!(*fake.revoked.lock().unwrap(), ["xoxp-example"]);
    }

    #[tokio::test]
    async fn storing_a_value_over_a_slack_sign_in_ends_it_though_another_of_its_authorization_is_kept()
     {
        use crate::slack::tests::{fake_slack, secret, store, user};
        crate::secrets::test_vault();
        let (fake, base) = fake_slack().await;
        let slack = Arc::new(crate::slack::tests::test_slack(base));
        let (router, policy) = router_talking_to_slack(slack).await;
        store(
            &policy,
            &secret(),
            mondenkind_store::SecretKind::SlackUser(user(false)),
            "xoxp-current",
        );
        // Of the same authorization, with a token of its own, which Slack may have ended
        // already: it does not spare the one replaced.
        store(
            &policy,
            &"user:alice/slack-old".parse().unwrap(),
            mondenkind_store::SecretKind::SlackUser(user(false)),
            "xoxp-old",
        );
        let (status, json) = call(
            &router,
            LAPTOP,
            "PUT",
            "/v1/secrets/user:alice/slack",
            Some(json!({"value":"plain"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(*fake.revoked.lock().unwrap(), ["xoxp-current"]);
        assert_eq!(json["replaced"]["state"], "ended", "{json}");
        let reason = json["replaced"]["reason"].as_str().unwrap();
        assert!(
            reason.contains("which user:alice/slack-old is of too"),
            "{reason}"
        );
    }

    #[tokio::test]
    async fn people_sign_in_to_slack_through_apps_they_or_their_groups_keep() {
        use crate::slack::tests::{CLIENT_ID, CLIENT_SECRET, REDIRECT, fake_slack};
        use crate::slack_login::tests::consent;
        crate::secrets::test_vault();
        let (fake, base) = fake_slack().await;
        let slack = Arc::new(crate::slack::tests::test_slack(base));
        let (router, policy) = router_talking_to_slack(slack.clone()).await;
        let app = |extra: Value| {
            let mut config = json!({
                "client_id": CLIENT_ID,
                "scopes": ["search:read", "users:read"],
                "redirect_uri": REDIRECT,
            });
            config
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            json!({ "kind": "slack-oauth-app", "value": CLIENT_SECRET, "config": config })
        };
        // A Slack app is stored with its user scopes and an https:// redirect URL.
        for (body, says) in [
            (
                json!({ "kind": "slack-oauth-app", "value": "x", "config": { "client_id": CLIENT_ID, "redirect_uri": REDIRECT } }),
                "scopes is needed",
            ),
            (
                app(json!({ "redirect_uri": "http://127.0.0.1:8765/callback" })),
                "ProxyBox requires an https://",
            ),
            (app(json!({ "client_id": "xoxb-1" })), "client ID"),
            (app(json!({ "team": "acme" })), "workspace's ID"),
        ] {
            let (status, json) = call(
                &router,
                LAPTOP,
                "PUT",
                "/v1/secrets/group:ops/slack-login",
                Some(body.clone()),
            )
            .await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {json}");
            assert!(json.to_string().contains(says), "{body}: {json}");
        }
        let mut readable = app(json!({}));
        readable["readable"] = json!(true);
        let (status, json) = call(
            &router,
            LAPTOP,
            "PUT",
            "/v1/secrets/group:ops/slack-login",
            Some(readable),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{json}");
        assert!(json.to_string().contains("is never handed out"), "{json}");
        for (name, body) in [
            ("plain", json!({ "value": "x" })),
            ("slack-login", app(json!({}))),
        ] {
            let path = format!("/v1/secrets/group:ops/{name}");
            let (status, json) = call(&router, LAPTOP, "PUT", &path, Some(body)).await;
            assert_eq!(status, StatusCode::OK, "{json}");
        }
        // A slack-user comes from signing in, never from a value sent.
        let (status, json) = call(
            &router,
            LAPTOP,
            "PUT",
            "/v1/secrets/user:alice/slack",
            Some(json!({
                "value": "xoxp-mine",
                "kind": "slack-user",
                "config": {
                    "app": "group:ops/slack-login", "client_id": CLIENT_ID,
                    "user_id": "U1", "team_id": "T1",
                },
            })),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{json}");
        assert!(
            json.to_string().contains("mondenkind user slack login"),
            "{json}"
        );

        let start = |peer, body: Value| {
            let router = router.clone();
            async move { call(&router, peer, "POST", "/v1/slack/logins", Some(body)).await }
        };
        for (peer, body, expected, says) in [
            (
                LAPTOP,
                json!({ "app": "group:ops/nothing" }),
                StatusCode::NOT_FOUND,
                "is no secret",
            ),
            (
                LAPTOP,
                json!({ "app": "group:ops/plain" }),
                StatusCode::UNPROCESSABLE_ENTITY,
                "not a slack-oauth-app",
            ),
            (
                BOBS_LAPTOP,
                json!({ "app": "group:ops/slack-login" }),
                StatusCode::FORBIDDEN,
                "keep",
            ),
            (
                LAPTOP,
                json!({ "app": "group:ops/slack-login", "scopes": ["chat:write"] }),
                StatusCode::UNPROCESSABLE_ENTITY,
                "is not among the app's scopes",
            ),
            (
                LAPTOP,
                json!({ "app": "group:ops/slack-login", "name": "temporary-slack" }),
                StatusCode::UNPROCESSABLE_ENTITY,
                "temporary",
            ),
        ] {
            let (status, json) = start(peer, body.clone()).await;
            assert_eq!(status, expected, "{body}: {json}");
            assert!(json.to_string().contains(says), "{body}: {json}");
        }

        let (status, started) = start(
            LAPTOP,
            json!({ "app": "group:ops/slack-login", "scopes": ["search:read"] }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{started}");
        let started: api::SlackLogin = serde_json::from_value(started).unwrap();
        assert_eq!(started.state, api::SlackLoginState::Waiting);
        assert_eq!(started.secret, "user:alice/slack");
        assert_eq!(started.redirect_uri, REDIRECT);
        assert!(
            started
                .authorization_url
                .contains("user_scope=search%3Aread")
        );
        let (status, _) = get(
            &router,
            BOBS_LAPTOP,
            &format!("/v1/slack/logins/{}", started.id),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (code, state) = consent(&fake, &started);
        let path = format!("/v1/slack/logins/{}/code", started.id);
        let (status, json) = call(
            &router,
            LAPTOP,
            "POST",
            &path,
            Some(json!({ "code": code, "state": "forged" })),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{json}");
        let (status, json) = call(
            &router,
            LAPTOP,
            "POST",
            &path,
            Some(json!({ "code": code, "state": state })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["state"], "done");
        assert_eq!(json["account"], "U0123ABCDE on Acme");
        // The token never comes this way.
        assert!(!json.to_string().contains("xoxp-"), "{json}");

        // Listed as hers, never readable.
        let (_, listed) = get(&router, LAPTOP, "/v1/secrets").await;
        assert!(!listed.to_string().contains("xoxp-"), "{listed}");
        let signed_in = listed
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["name"] == "slack")
            .unwrap()
            .clone();
        assert_eq!(signed_in["owner"], "user:alice");
        assert_eq!(signed_in["kind"], "slack-user");
        assert_eq!(signed_in["readable"], false);
        assert_eq!(signed_in["description"], "U0123ABCDE on Acme");

        // Removed: the user token is revoked on Slack.
        let (status, json) = call(
            &router,
            LAPTOP,
            "DELETE",
            "/v1/secrets/user:alice/slack",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["kind"], "slack-user");
        assert_eq!(json["sign_in"]["state"], "ended");
        assert_eq!(json["sign_in"]["service"], "slack");
        assert_eq!(*fake.revoked.lock().unwrap(), [format!("xoxp-{code}")]);
        let secret: mondenkind_core::SecretRef = "user:alice/slack".parse().unwrap();
        assert!(crate::secrets::spec(&read(&policy), &secret).is_err());

        // A rotating one: its refresh token goes, and the user token ProxyBox kept is revoked.
        *fake.answer.lock().unwrap() = crate::slack::tests::Answer::Rotating;
        let (_, started) = start(LAPTOP, json!({ "app": "group:ops/slack-login" })).await;
        let started: api::SlackLogin = serde_json::from_value(started).unwrap();
        let (code, state) = consent(&fake, &started);
        let path = format!("/v1/slack/logins/{}/code", started.id);
        let (_, json) = call(
            &router,
            LAPTOP,
            "POST",
            &path,
            Some(json!({ "code": code, "state": state })),
        )
        .await;
        assert_eq!(json["rotating"], true, "{json}");
        assert!(slack.keeps(&secret));
        let (status, json) = call(
            &router,
            LAPTOP,
            "DELETE",
            "/v1/secrets/user:alice/slack",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["sign_in"]["state"], "lapsing");
        let reason = json["sign_in"]["reason"].as_str().unwrap();
        assert!(reason.contains("within 12 hours"), "{reason}");
        assert!(!slack.keeps(&secret));
        assert_eq!(
            fake.revoked.lock().unwrap().last().unwrap(),
            &format!("xoxe.xoxp-{code}")
        );
    }

    #[tokio::test]
    async fn the_issuers_keys_are_read_by_anyone_on_the_tailnet() {
        // A program checking tokens is a tagged machine, or a device of nobody ProxyBox
        // knows: the keys are public, and asking for them says nothing of who asks.
        let key = std::env::temp_dir()
            .join(format!("mondenkind-user-api-{}", uuid::Uuid::new_v4()))
            .join("issuer.p8");
        let jwt = Arc::new(crate::jwt::Jwt::new(
            Arc::new(crate::oidc::Issuer::open(&key, "https://proxybox.example").unwrap()),
            SignedDuration::from_mins(10),
            None,
        ));
        let (router, _policy) = router_with(Some(jwt.clone())).await;
        for peer in [LAPTOP, SERVER, UNMAPPED, NOBODY] {
            let (status, json) = get(&router, peer, crate::jwt::JWKS_PATH).await;
            assert_eq!(status, StatusCode::OK, "{json}");
            assert_eq!(json, jwt.issuer().jwks());
            let (status, json) = get(&router, peer, crate::jwt::DISCOVERY_PATH).await;
            assert_eq!(status, StatusCode::OK, "{json}");
            assert_eq!(json["issuer"], "https://proxybox.example");
            assert_eq!(
                json["jwks_uri"],
                "https://proxybox.example/.well-known/jwks.json"
            );
        }
        // Everything else still asks who it is.
        let (status, _) = get(&router, NOBODY, "/v1/me").await;
        assert_ne!(status, StatusCode::OK);

        // Without an issuer there is nothing to read.
        let (router, _policy) = router_with(None).await;
        let (status, _) = get(&router, LAPTOP, crate::jwt::JWKS_PATH).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    /// Submits a request for `prod` from `environment`, as the environment API would.
    fn submit(policy: &SharedPolicy, environment: &str) -> String {
        let id = uuid::Uuid::new_v4().to_string();
        let request = PermissionRequest::new(
            RequestId::new(&id).unwrap(),
            EnvironmentId::new(environment).unwrap(),
            vec![RequestedItem::Set(PermissionSetId::new("prod").unwrap())],
            "deploy",
            None,
            Timestamp::now(),
        )
        .unwrap();
        write(policy).submit_request(request).unwrap();
        id
    }

    async fn call(
        router: &Router,
        peer: Ipv4Addr,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let request = Request::builder().method(method).uri(path);
        let mut request = match body {
            Some(body) => request
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string())),
            None => request.body(Body::empty()),
        }
        .unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(TailnetPeer(SocketAddr::from((peer, 40000)))));
        let response = router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let json = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
        (status, json)
    }

    async fn get(router: &Router, peer: Ipv4Addr, path: &str) -> (StatusCode, Value) {
        call(router, peer, "GET", path, None).await
    }

    fn ids(json: &Value, key: &str) -> Vec<String> {
        json.as_array()
            .unwrap()
            .iter()
            .map(|item| item[key].as_str().unwrap().to_owned())
            .collect()
    }

    #[tokio::test]
    async fn a_person_is_their_own_device_and_nothing_else() {
        let (router, _) = router().await;
        let (status, body) = get(&router, LAPTOP, "/v1/me").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body,
            json!({"user": "alice", "login": "alice@example.com", "device": "laptop"})
        );

        for (peer, why) in [
            (SERVER, "device server is tagged"),
            (
                UNMAPPED,
                "login mallory@example.com (device phone) belongs to no user",
            ),
            (NOBODY, "your address belongs to no device"),
        ] {
            let (status, body) = get(&router, peer, "/v1/me").await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{peer}");
            assert_eq!(body["code"], "unknown_person", "{peer}");
            assert!(
                body["message"].as_str().unwrap().starts_with(why),
                "{peer}: {body}"
            );
        }
    }

    #[tokio::test]
    async fn a_person_sees_the_environments_they_approve_for_and_their_requests() {
        let (router, policy) = router().await;
        let from_dev = submit(&policy, "dev");
        let from_shared = submit(&policy, "shared");
        let from_other = submit(&policy, "other");

        // Owned directly, or through group membership; bob's is not there.
        let (status, json) = get(&router, LAPTOP, "/v1/environments").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(ids(&json, "id"), ["dev", "shared"]);
        assert_eq!(json[1]["approvers"], json!(["alice", "carol"]));
        assert_eq!(json[0]["requestable_sets"][0]["id"], "prod");
        let (_, json) = get(&router, BOBS_LAPTOP, "/v1/environments").await;
        assert_eq!(ids(&json, "id"), ["other"]);

        let (status, json) = get(&router, LAPTOP, "/v1/requests").await;
        assert_eq!(status, StatusCode::OK);
        let mut listed = ids(&json, "id");
        listed.sort();
        let mut expected = vec![from_dev.clone(), from_shared.clone()];
        expected.sort();
        assert_eq!(listed, expected);
        let (_, json) = get(&router, LAPTOP, "/v1/requests?state=approved").await;
        assert_eq!(json, json!([]));

        // Other people's requests do not exist as far as alice can tell.
        let (status, json) = get(&router, LAPTOP, &format!("/v1/requests/{from_dev}")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["environment"], "dev");
        for path in [
            format!("/v1/requests/{from_other}"),
            "/v1/requests/nope".to_owned(),
        ] {
            let (status, json) = get(&router, LAPTOP, &path).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
            assert_eq!(json["code"], "unknown_request", "{path}");
        }
        let (status, json) = call(
            &router,
            LAPTOP,
            "POST",
            &format!("/v1/requests/{from_other}/approve"),
            Some(json!({})),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(json["code"], "unknown_request");

        // Nobody is nobody here too.
        let (status, json) = get(&router, SERVER, "/v1/requests").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(json["code"], "unknown_person");
    }

    #[tokio::test]
    async fn what_was_asked_under_a_name_is_unknown_to_its_next_owner() {
        let (router, policy) = router().await;
        let open = submit(&policy, "dev");
        let approved = submit(&policy, "dev");
        let (status, json) = call(
            &router,
            LAPTOP,
            "POST",
            &format!("/v1/requests/{approved}/approve"),
            Some(json!({"expires_in": "30m"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["owner"], "user:alice");
        let holds = || {
            read(&policy)
                .check_domain(
                    &EnvironmentId::new("dev").unwrap(),
                    &DomainName::parse("prod.example.net").unwrap(),
                    Timestamp::now(),
                )
                .is_allowed()
        };
        assert!(holds());

        // The name `dev` becomes an environment of bob's, who may ask for `prod` as well.
        let mut definitions = read(&policy).definitions().clone();
        definitions
            .environments
            .iter_mut()
            .find(|environment| environment.id.as_str() == "dev")
            .unwrap()
            .owner = Principal::User(UserId::new("bob").unwrap());
        write(&policy)
            .replace_definitions(definitions, Via::AdminOperator, None)
            .unwrap();
        assert!(!holds());

        // bob approves for it now, and knows nothing of what was asked while it was alice's.
        let (_, json) = get(&router, BOBS_LAPTOP, "/v1/environments").await;
        assert_eq!(ids(&json, "id"), ["dev", "other"]);
        let (_, json) = get(&router, BOBS_LAPTOP, "/v1/requests").await;
        assert_eq!(json, json!([]));
        for (method, path, body) in [
            ("GET", format!("/v1/requests/{open}"), None),
            (
                "POST",
                format!("/v1/requests/{open}/approve"),
                Some(json!({})),
            ),
            ("POST", format!("/v1/requests/{approved}/revoke"), None),
        ] {
            let (status, json) = call(&router, BOBS_LAPTOP, method, &path, body).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}");
            assert_eq!(json["code"], "unknown_request", "{method} {path}");
        }
        // Nor are they alice's to decide any more: the environment is not hers.
        let (_, json) = get(&router, LAPTOP, "/v1/requests").await;
        assert_eq!(json, json!([]));
        assert!(!holds());
    }

    #[tokio::test]
    async fn decisions_are_made_as_the_person_the_tailnet_says() {
        let (router, policy) = router().await;
        let from_dev = submit(&policy, "dev");
        let from_shared = submit(&policy, "shared");

        // No `by`: the body may not even try to say who decides.
        let path = format!("/v1/requests/{from_dev}/approve");
        let (status, _) = call(
            &router,
            LAPTOP,
            "POST",
            &path,
            Some(json!({"by": "bob", "expires_in": "30m"})),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        let (status, json) = call(
            &router,
            LAPTOP,
            "POST",
            &path,
            Some(json!({"expires_in": "2h"})),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(json["code"], "approval_too_long");
        // An expiry no time can be counted to is no duration at all.
        let (status, json) = call(
            &router,
            LAPTOP,
            "POST",
            &path,
            Some(json!({"expires_in": "3000000d"})),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{json}");
        assert_eq!(json["code"], "invalid_request");
        let (status, json) = call(
            &router,
            LAPTOP,
            "POST",
            &path,
            Some(json!({"expires_in": "30m"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["state"], "approved");
        assert_eq!(json["by"], "alice");
        assert!(json["expires_at"].is_string());
        let (status, json) = call(&router, LAPTOP, "POST", &path, Some(json!({}))).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(json["code"], "not_pending");

        // A group member decides for the group's environment, with a reason.
        let (status, json) = call(
            &router,
            LAPTOP,
            "POST",
            &format!("/v1/requests/{from_shared}/deny"),
            Some(json!({"reason": "not today"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["state"], "denied");
        assert_eq!(json["by"], "alice");
        assert_eq!(json["denial_reason"], "not today");

        // Revoking ends the approval; the listing shows both outcomes.
        let (status, json) = call(
            &router,
            LAPTOP,
            "POST",
            &format!("/v1/requests/{from_dev}/revoke"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["state"], "revoked");
        assert_eq!(json["by"], "alice");
        let (_, json) = get(&router, LAPTOP, "/v1/requests?state=revoked").await;
        assert_eq!(ids(&json, "id"), [from_dev]);
        let (_, json) = get(&router, LAPTOP, "/v1/requests?state=denied").await;
        assert_eq!(ids(&json, "id"), [from_shared]);
    }
}
