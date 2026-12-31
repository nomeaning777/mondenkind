//! The HTTP API: environments submit permission requests, approvers decide them.
//!
//! Two routers share one implementation. The environment router identifies its caller by peer
//! address and lets it see only its own requests. The admin router sees every request and
//! performs decisions; it has no authentication yet, so it must listen on a private address.

use std::net::{IpAddr, SocketAddr};

use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use jiff::Timestamp;
use mondenkind_api as api;
use mondenkind_core::{
    DomainMatcher, IsolatedEnvironment, Permission, PermissionRequest, PermissionSet,
    PermissionSetId, Policy, PolicyError, RequestError, RequestId, RequestState, RequestedItem,
    SecretLookupError, SecretRef, UserId,
};
use serde::Deserialize;
use tracing::{info, warn};

use crate::definitions::DefinitionsFile;
use crate::duration::{duration_to_span, span_to_duration};
use crate::notify::Notifications;
use crate::secrets::{self, SecretError};
use crate::state::{PersistentPolicy, SharedPolicy, WriteError};
pub(crate) use crate::state::{read, write};
use crate::tailnet::Nodes;
use mondenkind_store::{SecretKind, Via};

use crate::admin::AdminCaller;

/// What every handler works with.
#[derive(Clone)]
pub struct ApiState {
    pub policy: SharedPolicy,
    /// Told about submitted and changed requests.
    pub notifications: Notifications,
    /// The approval channel, when one is configured: asked whether it shows a request whole
    /// before the request is taken.
    pub approval_channel: Option<std::sync::Arc<dyn mondenkind_approval::ApprovalChannel>>,
    /// The CA environments must trust for intercepted connections, when there is one.
    pub authority: Option<std::sync::Arc<mondenkind_tls::Authority>>,
    /// Mints GitHub App installation tokens.
    pub github: std::sync::Arc<crate::github::Minter>,
    /// Puts the policy's injected secrets onto requests ProxyBox makes for an environment.
    pub injector: std::sync::Arc<crate::http::PolicyRequestHandler>,
    /// Relays MCP servers.
    pub mcp: std::sync::Arc<crate::mcp::Relay>,
    /// The environments' tailnet nodes, when ProxyBox is on a tailnet.
    pub nodes: Option<std::sync::Arc<Nodes>>,
    /// The egresses, when ProxyBox is on a tailnet.
    pub egresses: Option<std::sync::Arc<crate::egress::Egresses>>,
    /// Where the CLI binaries handed to environments are (`[api] dist_dir`).
    pub dist_dir: std::path::PathBuf,
    /// What became of the environments' attempts, for them to read.
    pub env_log: std::sync::Arc<crate::env_log::EnvLog>,
    /// Tokens for GCP's workload identity federation, when `[gcp]` is configured.
    pub gcp: Option<std::sync::Arc<crate::gcp::Gcp>>,
    /// Tokens for programs inside that check them, when `[issuer]` is configured.
    pub jwt: Option<std::sync::Arc<crate::jwt::Jwt>>,
    /// ProxyBox's listeners, for `GET /v1/setup`.
    pub listeners: Listeners,
    /// The names environments have for one another.
    pub environment_names: crate::environment_names::EnvironmentNames,
    /// Logging in at Warpgate with the keys ProxyBox holds for the environments' users
    /// there, when `[warpgate]` is configured.
    pub warpgate: Option<std::sync::Arc<crate::warpgate_login::Logins>>,
}

/// The ports ProxyBox listens on, as `GET /v1/setup` tells the environments; `None` for a
/// listener that is not configured. From the configuration, at start.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Listeners {
    pub forward_proxy: Option<u16>,
    /// The SNTP server.
    pub ntp: Option<u16>,
    pub transparent_tls: Option<u16>,
    pub transparent_http: Option<u16>,
    pub tcp_transparent: Option<u16>,
    /// The raw TCP range, as text.
    pub tcp_addresses: String,
    /// The port of Cloud SQL's server side proxy, when connections to Cloud SQL instances
    /// are carried: where ProxyBox can learn their addresses, which takes `[gcp]`.
    pub cloudsql: Option<u16>,
}

/// Routes for environments. Serve with `into_make_service_with_connect_info::<SocketAddr>()`.
pub fn environment_router(state: ApiState) -> Router {
    Router::new()
        .route("/v1/environment", get(environment))
        .route("/v1/setup", get(setup))
        .route("/v1/env", get(environment_env))
        .route("/v1/exec-env", get(environment_exec_env))
        .route("/v1/gitconfig", get(environment_gitconfig))
        .route("/v1/bootstrap", get(bootstrap))
        .route("/v1/log", get(environment_log))
        .route("/v1/gcp", get(gcp_status))
        .route("/v1/gcp/token", get(gcp_token))
        .route("/v1/jwt", get(jwt_status))
        .route("/v1/jwt/token", get(jwt_token))
        .route(crate::jwt::JWKS_PATH, get(issuer_jwks))
        .route(crate::jwt::DISCOVERY_PATH, get(issuer_discovery))
        .route("/v1/requests", get(list_own_requests).post(submit_request))
        .route("/v1/requests/{id}", get(get_own_request))
        .route("/v1/requests/{id}/release", post(release_request))
        .route("/v1/secrets", get(list_secrets))
        .route("/v1/secrets/{name}", get(get_secret))
        .route("/v1/secrets/{name}/release", post(release_secret))
        .route("/v1/ssh", get(list_ssh_keys))
        .route("/v1/ssh/sign", post(sign_ssh))
        .route("/v1/warpgate", get(warpgate_status))
        .route("/v1/ca", get(get_ca))
        .route("/v1/skills", get(crate::skills::list))
        .route("/v1/skills/{name}/{*path}", get(crate::skills::file))
        .route("/v1/cli", get(crate::dist::list))
        .route("/v1/cli/{os}/{arch}", get(crate::dist::binary))
        .route("/v1/mcp", get(list_mcp_servers))
        .route(
            "/v1/mcp/{server}",
            post(crate::mcp::post)
                .get(crate::mcp::get)
                .delete(crate::mcp::delete),
        )
        .with_state(state)
}

/// Routes for approvers.
pub fn admin_router(state: ApiState) -> Router {
    Router::new()
        .route("/v1/requests", get(list_all_requests))
        .route("/v1/requests/{id}", get(get_any_request))
        .route("/v1/requests/{id}/approve", post(approve))
        .route("/v1/requests/{id}/deny", post(deny))
        .route("/v1/requests/{id}/revoke", post(revoke))
        .route("/v1/definitions", put(put_definitions))
        .route("/v1/supplies", get(wanted_supplies))
        .route("/v1/supplies/{owner}/{name}", put(supply))
        .route("/v1/audit", get(audit_trail))
        .with_state(state)
}

/// An error response: status plus the JSON body every client can read.
#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub body: api::Error,
}

impl ApiError {
    pub(crate) fn new(
        status: StatusCode,
        code: api::ErrorCode,
        message: impl Into<String>,
    ) -> Self {
        Self {
            status,
            body: api::Error {
                code,
                message: message.into(),
            },
        }
    }

    pub(crate) fn invalid(message: impl Into<String>) -> Self {
        Self::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            api::ErrorCode::InvalidRequest,
            message,
        )
    }

    fn unknown_environment() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            api::ErrorCode::UnknownEnvironment,
            "your address belongs to no environment",
        )
    }

    pub(crate) fn unknown_person(message: impl Into<String>) -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            api::ErrorCode::UnknownPerson,
            message,
        )
    }

    pub(crate) fn unknown_request(id: &str) -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            api::ErrorCode::UnknownRequest,
            format!("unknown request {id}"),
        )
    }
}

impl From<SecretError> for ApiError {
    fn from(error: SecretError) -> Self {
        use api::ErrorCode as Code;
        let message = error.to_string();
        let (status, code) = match error {
            SecretError::NotFound(_) | SecretError::Lookup(SecretLookupError::NotGranted(_)) => {
                (StatusCode::NOT_FOUND, Code::UnknownSecret)
            }
            SecretError::Lookup(SecretLookupError::Ambiguous { .. }) => {
                (StatusCode::CONFLICT, Code::AmbiguousSecret)
            }
            SecretError::Unavailable { .. } => {
                warn!(%message, "a granted secret could not be handed out");
                (StatusCode::INTERNAL_SERVER_ERROR, Code::SecretUnavailable)
            }
            SecretError::NeedsScope { .. } => {
                (StatusCode::UNPROCESSABLE_ENTITY, Code::InvalidRequest)
            }
            SecretError::NotReadable(_) => (StatusCode::FORBIDDEN, Code::SecretNotReadable),
        };
        Self::new(status, code, message)
    }
}

impl From<PolicyError> for ApiError {
    fn from(error: PolicyError) -> Self {
        use StatusCode as S;
        use api::ErrorCode as Code;
        let message = error.to_string();
        let (status, code) = match error {
            PolicyError::UnknownEnvironment(_) => (S::FORBIDDEN, Code::UnknownEnvironment),
            PolicyError::UnknownRequest(_) => (S::NOT_FOUND, Code::UnknownRequest),
            PolicyError::NotRequestable { .. }
            | PolicyError::SecretNotAvailable { .. }
            | PolicyError::EnvironmentNotRequestable(_)
            | PolicyError::WarpgateRoleNotRequestable(_)
            | PolicyError::EgressNotRequestable(_)
            | PolicyError::TemporarySecretRequested { .. } => (S::FORBIDDEN, Code::NotRequestable),
            PolicyError::TemporarySecret { .. } | PolicyError::NoTemporarySecret(_) => {
                (S::UNPROCESSABLE_ENTITY, Code::InvalidRequest)
            }
            PolicyError::ValueRequired(_) => (S::CONFLICT, Code::ValueRequired),
            PolicyError::NoApprover(_) => (S::CONFLICT, Code::NoApprover),
            PolicyError::NotAnApprover { .. } | PolicyError::RequestOfAnotherOwner { .. } => {
                (S::FORBIDDEN, Code::NotAnApprover)
            }
            PolicyError::ApprovalTooLong { .. } => (S::UNPROCESSABLE_ENTITY, Code::ApprovalTooLong),
            PolicyError::ExpiryNotAfterApproval(_) => {
                (S::UNPROCESSABLE_ENTITY, Code::InvalidRequest)
            }
            PolicyError::Request(RequestError::NotPending(_)) => (S::CONFLICT, Code::NotPending),
            PolicyError::Request(RequestError::NotApproved(_)) => (S::CONFLICT, Code::NotApproved),
            PolicyError::NotInForce { .. } => (S::CONFLICT, Code::NotInForce),
            PolicyError::Request(_) => (S::UNPROCESSABLE_ENTITY, Code::InvalidRequest),
            PolicyError::DuplicateRequest(_)
            | PolicyError::DuplicatePermissionSet(_)
            | PolicyError::DuplicateEnvironment(_)
            | PolicyError::UnknownPermissionSet { .. }
            | PolicyError::UnknownPrincipal { .. }
            | PolicyError::UnknownGroup(_)
            | PolicyError::UnknownMember { .. }
            | PolicyError::UndeclaredPrincipal(_)
            | PolicyError::UnknownAdditionalGroup { .. }
            | PolicyError::AdditionalGroupCycle(_)
            | PolicyError::NotSelectable { .. }
            | PolicyError::OverlappingAddresses { .. }
            | PolicyError::ServePort { .. }
            | PolicyError::ServeTarget { .. }
            | PolicyError::UnknownEnvironmentOwner { .. }
            | PolicyError::TemporarySecretInSet { .. } => {
                warn!(%error, "unexpected policy error in the API");
                (S::INTERNAL_SERVER_ERROR, Code::Internal)
            }
        };
        Self::new(status, code, message)
    }
}

impl From<WriteError> for ApiError {
    fn from(error: WriteError) -> Self {
        match error {
            WriteError::Policy(error) => error.into(),
            WriteError::Scope(error) => Self::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                api::ErrorCode::InvalidRequest,
                error.to_string(),
            ),
            WriteError::McpServer(error) => Self::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                api::ErrorCode::InvalidRequest,
                error.to_string(),
            ),
            WriteError::Variable(error) => Self::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                api::ErrorCode::InvalidRequest,
                error.to_string(),
            ),
            WriteError::Declared { .. } => Self::new(
                StatusCode::CONFLICT,
                api::ErrorCode::InvalidRequest,
                error.to_string(),
            ),
            WriteError::KeepsKey { .. } => Self::new(
                StatusCode::CONFLICT,
                api::ErrorCode::SecretExists,
                error.to_string(),
            ),
            WriteError::Reserved { .. } => Self::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                api::ErrorCode::InvalidRequest,
                error.to_string(),
            ),
            WriteError::Store(_) | WriteError::NotSaved(_) => {
                Self::new(S_INTERNAL, api::ErrorCode::Internal, error.to_string())
            }
        }
    }
}

const S_INTERNAL: StatusCode = StatusCode::INTERNAL_SERVER_ERROR;

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(self.body)).into_response()
    }
}

pub(crate) type ApiResult<T> = Result<Json<T>, ApiError>;

/// The environment behind `peer`, or the error every environment route answers with.
pub(crate) fn identify(policy: &Policy, peer: IpAddr) -> Result<&IsolatedEnvironment, ApiError> {
    policy
        .identify(peer)
        .ok_or_else(ApiError::unknown_environment)
}

// ---- environment routes ----

/// An SSH key an environment holds: the secret, its public line, and each server it logs
/// in to with the grant that says so.
type HeldSshKey = (
    mondenkind_core::SecretRef,
    Option<String>,
    Vec<(mondenkind_core::SshTarget, mondenkind_core::Grant)>,
);

/// The SSH keys `environment` may log in with now, each with its servers: grants of an
/// `ssh-key` secret that say where it logs in. One a set names that its owner has not made
/// yet is there too, without a public half, so that the environment can say what is missing.
fn ssh_keys(
    policy: &crate::state::PersistentPolicy,
    environment: &IsolatedEnvironment,
    now: Timestamp,
) -> Vec<HeldSshKey> {
    let mut keys: Vec<HeldSshKey> = Vec::new();
    for grant in policy.secret_grants(environment, now) {
        let targets = grant.permission.ssh();
        let Some((secret, _)) = grant.permission.secret().filter(|_| !targets.is_empty()) else {
            continue;
        };
        let public_key = match policy
            .definitions()
            .secret(&secret.owner, &secret.name)
            .map(|spec| &spec.kind)
        {
            Some(mondenkind_store::SecretKind::SshKey(key)) => Some(key.public_key().to_owned()),
            None => None,
            // Another kind of secret under that name: nothing SSH can use.
            Some(_) => continue,
        };
        let at = match keys.iter().position(|(known, _, _)| known == secret) {
            Some(at) => at,
            None => {
                keys.push((secret.clone(), public_key, Vec::new()));
                keys.len() - 1
            }
        };
        for target in targets {
            keys[at].2.push((target.clone(), grant.clone()));
        }
    }
    keys
}

/// What the key ProxyBox holds for `user` at Warpgate is called where SSH keys are named
/// by their secrets: it is nobody's secret, and no secret is called so.
fn warpgate_key_name(user: &mondenkind_warpgate::Username) -> String {
    format!("warpgate:{user}")
}

/// The key `environment` may log in with at Warpgate at `now`, as `GET /v1/ssh` lists a
/// key: with Warpgate for the one server it logs in to. None while the environment has no
/// such key, or one that is none to log in with at the moment.
fn warpgate_key(
    logins: &crate::warpgate_login::Logins,
    policy: &Policy,
    environment: &IsolatedEnvironment,
    now: Timestamp,
) -> Option<api::SshKey> {
    let held = logins.key(policy, environment, now)?;
    let bastion = logins.bastion();
    Some(api::SshKey {
        secret: warpgate_key_name(&held.user),
        public_key: Some(held.public_key),
        targets: vec![api::SshTarget {
            host: bastion.host().to_string(),
            port: bastion.port(),
            host_keys: bastion
                .host_keys()
                .iter()
                .map(ToString::to_string)
                .collect(),
            // For whoever reads the list. What is signed is a login read as Warpgate reads
            // one, which a pattern cannot say (`crate::warpgate_login`).
            users: vec![format!("{}:*", held.user)],
            any_client: bastion.any_client(),
            source: "warpgate".to_owned(),
            expires_at: held.until.map(as_warpgate_ends),
        }],
    })
}

/// When a role that the policy ends at `end` ends at Warpgate, which is what an
/// environment is told: Warpgate keeps an end to the second, and is given the policy's
/// without what is left of its second, so that the role is over there no later than here.
fn as_warpgate_ends(end: Timestamp) -> Timestamp {
    mondenkind_warpgate::to_the_second(end)
}

async fn list_ssh_keys(
    State(ApiState {
        policy, warpgate, ..
    }): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> ApiResult<Vec<api::SshKey>> {
    let policy = read(&policy);
    let environment = identify(&policy, peer.ip())?;
    let now = Timestamp::now();
    let keys: Vec<api::SshKey> = ssh_keys(&policy, environment, now)
        .into_iter()
        .map(|(secret, public_key, targets)| api::SshKey {
            secret: secret.to_string(),
            public_key,
            targets: targets
                .into_iter()
                .map(|(target, grant)| {
                    let parts = target.parts();
                    api::SshTarget {
                        host: parts.host,
                        port: parts.port,
                        host_keys: parts.host_keys,
                        users: parts.users,
                        any_client: parts.any_client,
                        source: secrets::source_of(&grant),
                        expires_at: secrets::expiry_of(&grant),
                    }
                })
                .collect(),
        })
        .collect();
    // The key for Warpgate comes before the others: an agent offers a server its keys in
    // the order they are listed in, and a server takes only so many that it does not know
    // before it ends the connection. At Warpgate the first key offered is then the one
    // that logs in.
    let at_warpgate = warpgate
        .as_deref()
        .and_then(|logins| warpgate_key(logins, &policy, environment, now));
    Ok(Json(at_warpgate.into_iter().chain(keys).collect()))
}

fn warpgate_not_configured() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        api::ErrorCode::Internal,
        "this ProxyBox keeps no users at a Warpgate bastion; [warpgate] is not configured",
    )
}

/// What an environment is told where it has no key to log in with at Warpgate as `user`:
/// what is in the way, as far as the rounds know, and what to do about it, which is to
/// wait, or to tell its user. None for an environment that holds no role: it has nothing
/// to log in for, which is no problem to tell of.
///
/// What is in the way is said by its kind. Which release Warpgate is, what the token
/// lacks and what Warpgate answered are for whoever runs ProxyBox, and are in its log.
fn why_no_login(
    why: &crate::warpgate_sync::NoKey,
    user: &mondenkind_warpgate::Username,
) -> Option<String> {
    use crate::warpgate::Unfit;
    use crate::warpgate_sync::NoKey;

    let again = crate::warpgate_sync::BETWEEN_ROUNDS.as_secs();
    let what = match why {
        NoKey::NoRole => return None,
        NoKey::NotYet => "ProxyBox has yet to see to it that the user holds at Warpgate what the permission sets give this environment now. That usually takes seconds; if it stays so, tell the user, and ProxyBox's log says why".to_owned(),
        NoKey::Silent => format!(
            "ProxyBox gets no answer from Warpgate, and cannot see to it that the user holds there what the permission sets give this environment now. It asks again every {again} seconds; if it stays so, tell the user"
        ),
        NoKey::Unfit(unfit) => {
            let kind = match unfit {
                Unfit::Token => {
                    "Warpgate does not take the token ProxyBox has for it, which is none it knows, or it has blocked ProxyBox's address, as it does for a while after logins from there failed too often"
                }
                Unfit::Release(_) | Unfit::Nameless(_) => {
                    "its release is not one ProxyBox keeps users at, which takes 0.30.4 or later"
                }
                Unfit::Lacks(_) => {
                    "the token ProxyBox has for it may not do all that keeping users there takes"
                }
            };
            format!(
                "ProxyBox keeps no users at this Warpgate as things are: {kind}. Tell the user: whoever runs ProxyBox has to put that right, and ProxyBox's log says more"
            )
        }
        NoKey::Unread => format!(
            "ProxyBox could not go over its users at Warpgate when it last tried, and tries again every {again} seconds. If it stays so, tell the user: ProxyBox's log says why"
        ),
        NoKey::NameTaken => format!(
            "Warpgate has a user called {user} that ProxyBox did not make, and ProxyBox makes none beside it. Tell the user: whoever administers Warpgate has to remove that user, or call it otherwise"
        ),
        NoKey::NotKept => format!(
            "Warpgate does not keep the user {user} as one that logs in under that name with a key alone. Tell the user: ProxyBox's log says what Warpgate answered"
        ),
        NoKey::Failed => format!(
            "ProxyBox could not give the user at Warpgate what it is to hold when it last tried, and tries again every {again} seconds. If it stays so, tell the user: ProxyBox's log says what failed"
        ),
    };
    Some(format!("no login is signed at the moment: {what}"))
}

/// What the environment has at the Warpgate bastion now: where the bastion is, its user
/// there, the roles it holds, which of them Warpgate has none called as, and which
/// targets each reaches with the login that names it, and the key it logs in with, or
/// why no login is signed ([`why_no_login`]).
async fn warpgate_status(
    State(ApiState {
        policy, warpgate, ..
    }): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> ApiResult<api::Warpgate> {
    let logins = warpgate.ok_or_else(warpgate_not_configured)?;
    let policy = read(&policy);
    let environment = identify(&policy, peer.ip())?;
    let at = logins
        .at_warpgate(&policy, environment, Timestamp::now())
        .ok_or_else(|| {
            ApiError::new(
                S_INTERNAL,
                api::ErrorCode::Internal,
                "what this environment is called is no name a user at Warpgate can have",
            )
        })?;
    let bastion = logins.bastion();
    let (public_key, missing, problem) = match at.key {
        Ok(usable) => (Some(usable.public_key), usable.missing, None),
        Err(why) => (None, Vec::new(), why_no_login(&why, &at.user)),
    };
    Ok(Json(api::Warpgate {
        host: bastion.host().to_string(),
        port: bastion.port(),
        host_keys: bastion
            .host_keys()
            .iter()
            .map(ToString::to_string)
            .collect(),
        any_client: bastion.any_client(),
        user: at.user.to_string(),
        roles: at
            .roles
            .iter()
            .map(|(role, end)| api::WarpgateRole {
                role: role.to_string(),
                expires_at: end.map(as_warpgate_ends),
                missing: missing.contains(role),
                targets: at.reached.get(role).map(|reached| {
                    let told = |target: &crate::warpgate_sync::Reached| api::WarpgateTarget {
                        name: target.name.clone(),
                        description: target.description.clone(),
                        // As Warpgate reads a login: the target after the user.
                        login: at.user.login(&target.name),
                    };
                    reached.iter().map(told).collect()
                }),
            })
            .collect(),
        public_key,
        problem,
    }))
}

/// What an environment is to do about a login at the bastion that was not signed with
/// the key of its user there: said in its log beside why the login was not signed.
fn warpgate_advice(refusal: &crate::ssh::Refusal) -> &'static str {
    use crate::ssh::Refusal;
    match refusal {
        Refusal::NotItsUser { .. } => {
            "log in as this environment's own user, which `mondenkind ssh warpgate` names; the key signs nobody else's logins"
        }
        Refusal::NotWarpgate => {
            "the key logs in at the bastion and nowhere else; `mondenkind ssh warpgate` says where the bastion is"
        }
        Refusal::UnprovenAtWarpgate => {
            "use OpenSSH's `ssh` (8.9 or later), which says which server it talks to; for another client, tell the user: ProxyBox can be set up to sign for any client at the bastion"
        }
        Refusal::Unsettled { .. } => {
            "wait a moment and try again: logins are signed once the user holds at Warpgate what the permission sets give now; `mondenkind ssh warpgate` says whether that is so, and what is in the way where it is not"
        }
        _ => "ProxyBox signs SSH logins from this environment only, and nothing else",
    }
}

/// Signs what `asked` is with the key ProxyBox holds for `environment`'s user at
/// Warpgate, where that is the key asked for: a login of that user, to Warpgate
/// ([`crate::warpgate_login`]). None where the key asked for is not that one.
///
/// What became of it is noted for the environment, as an attempt at its own user there:
/// signed, or not signed with why and what to do about it. A key that is not the
/// environment's is nothing of the bastion's, and nothing is noted of it here.
fn sign_at_warpgate(
    logins: &crate::warpgate_login::Logins,
    policy: &PersistentPolicy,
    environment: &IsolatedEnvironment,
    env_log: &crate::env_log::EnvLog,
    now: Timestamp,
    asked: &crate::warpgate_login::Asked<'_>,
) -> Option<ApiResult<api::SshSignature>> {
    use crate::env_log::{Event, Subject, What};
    use crate::warpgate_login::NotSigned;
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;

    let signed = match logins.sign(policy, environment, now, asked) {
        Ok(signed) => signed,
        Err(NotSigned::NotItsKey) => return None,
        Err(NotSigned::Refused { user, refusal }) => {
            info!(environment = %environment.id, %user, %refusal, "SSH login at Warpgate not signed");
            env_log.record(
                &environment.id,
                Event::refused(What::Ssh, Subject::Warpgate(user), "SSH login not signed")
                    .example(refusal.to_string())
                    .advice(warpgate_advice(&refusal)),
            );
            return Some(Err(ApiError::new(
                StatusCode::FORBIDDEN,
                api::ErrorCode::SshRefused,
                refusal.to_string(),
            )));
        }
        Err(NotSigned::Key { user, error }) => {
            warn!(environment = %environment.id, %user, %error, "the key for Warpgate could not sign");
            let message = format!("the key of {user} at Warpgate is unavailable: {error}");
            env_log.record(
                &environment.id,
                Event::failed(What::Ssh, Subject::Warpgate(user), "SSH key is unavailable")
                    .advice("tell the user; ProxyBox's log has the details"),
            );
            return Some(Err(ApiError::new(
                StatusCode::BAD_GATEWAY,
                api::ErrorCode::SecretUnavailable,
                message,
            )));
        }
    };
    let bastion = logins.bastion();
    let to = format!("{}@{}:{}", signed.login, bastion.host(), bastion.port());
    // The name is the environment's to write, beyond the user's part of it: said as text
    // within quotes, so that nothing in it reads as the log's own.
    info!(environment = %environment.id, user = %signed.user, ?to, proved = signed.proved, "SSH login at Warpgate signed");
    policy.audit().ssh_signed(
        &environment.id,
        &warpgate_key_name(&signed.user),
        &to,
        signed.proved,
    );
    env_log.record(
        &environment.id,
        Event::allowed(What::Ssh, Subject::Warpgate(signed.user)),
    );
    Some(Ok(Json(api::SshSignature {
        signature: STANDARD.encode(signed.signature),
    })))
}

/// The most that is signed: a login is a few hundred bytes.
const SSH_DATA_LIMIT: usize = 16 * 1024;

/// Signs a login with an SSH key ProxyBox holds, if a set the environment holds allows
/// that login: to that server, under that name. The key stays here.
///
/// A key that is no secret's may be the one ProxyBox holds for the environment's own user
/// at Warpgate, which signs that user's logins there ([`sign_at_warpgate`]).
async fn sign_ssh(
    State(ApiState {
        policy,
        env_log,
        warpgate,
        ..
    }): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(body): Json<api::SshSign>,
) -> ApiResult<api::SshSignature> {
    use crate::env_log::{Event, Subject, What};
    use crate::ssh::{Binding, Login, Refusal};
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;

    let decode = |field: &str, text: &str| {
        STANDARD
            .decode(text)
            .ok()
            .filter(|bytes| bytes.len() <= SSH_DATA_LIMIT)
            .ok_or_else(|| ApiError::invalid(format!("{field}: not base64, or too long")))
    };
    let key = decode("key", &body.key)?;
    let data = decode("data", &body.data)?;
    let binding = body
        .binding
        .as_ref()
        .map(|binding| {
            Ok::<_, ApiError>(Binding {
                host_key: decode("binding.host_key", &binding.host_key)?,
                signature: decode("binding.signature", &binding.signature)?,
            })
        })
        .transpose()?;
    let refused = |refusal: &Refusal| {
        ApiError::new(
            StatusCode::FORBIDDEN,
            api::ErrorCode::SshRefused,
            refusal.to_string(),
        )
    };

    let policy = read(&policy);
    let environment = identify(&policy, peer.ip())?;
    let now = Timestamp::now();
    let keys = ssh_keys(&policy, environment, now);
    let Some((secret, _, targets)) = keys.iter().find(|(_, line, _)| {
        line.as_deref()
            .and_then(crate::ssh::blob_of_line)
            .as_deref()
            == Some(key.as_slice())
    }) else {
        // No secret's key: the one for Warpgate, where it is that, and else none that the
        // environment has.
        let asked = crate::warpgate_login::Asked {
            key: &key,
            data: &data,
            binding: binding.as_ref(),
            forwarded: body.forwarded,
        };
        return warpgate
            .as_deref()
            .and_then(|logins| {
                sign_at_warpgate(logins, &policy, environment, &env_log, now, &asked)
            })
            .unwrap_or_else(|| {
                Err(ApiError::new(
                    StatusCode::NOT_FOUND,
                    api::ErrorCode::UnknownSecret,
                    "no permission set this environment holds logs in with that key",
                ))
            });
    };
    let subject = Subject::Secret(secret.clone());
    let decided = Login::parse(&data)
        .ok_or(Refusal::NotALogin)
        .and_then(|login| {
            if login.key != key {
                return Err(Refusal::OtherKey);
            }
            let targets: Vec<&mondenkind_core::SshTarget> =
                targets.iter().map(|(target, _)| target).collect();
            let allowed = crate::ssh::decide(&targets, &login, binding.as_ref(), body.forwarded)?;
            Ok((
                login.user.to_owned(),
                allowed.target.clone(),
                allowed.proved,
            ))
        });
    let (user, target, proved) = match decided {
        Ok(allowed) => allowed,
        Err(refusal) => {
            info!(environment = %environment.id, %secret, %refusal, "SSH login not signed");
            let event = Event::refused(What::Secret, subject, "SSH login not signed")
                .example(refusal.to_string());
            env_log.record(
                &environment.id,
                match &refusal {
                    Refusal::User { .. } | Refusal::UnknownServer => event.advice(
                        "the key logs in only where and as whom the permission sets say (`mondenkind ssh`); ask the owner for another login",
                    ),
                    Refusal::Unproven => event.advice(
                        "use OpenSSH's `ssh` (8.9 or later), or ask the owner to allow any client for this server",
                    ),
                    _ => event.advice("ProxyBox signs SSH logins from this environment only, and nothing else"),
                },
            );
            return Err(refused(&refusal));
        }
    };
    let value = secrets::spec(&policy, secret)
        .and_then(|spec| secrets::read_value(secret, spec))
        .map_err(|error| {
            env_log.record(
                &environment.id,
                Event::failed(What::Secret, subject.clone(), "SSH key is unavailable")
                    .advice("tell the owner; ProxyBox's log has the details"),
            );
            ApiError::from(error)
        })?;
    let signature = crate::ssh::sign(value.expose(), &data).map_err(|error| {
        warn!(environment = %environment.id, %secret, %error, "SSH key could not sign");
        ApiError::new(
            StatusCode::BAD_GATEWAY,
            api::ErrorCode::SecretUnavailable,
            format!("secret {secret} is unavailable: {error}"),
        )
    })?;
    let to = format!("{user}@{}:{}", target.host(), target.port());
    info!(environment = %environment.id, %secret, %to, proved, "SSH login signed");
    policy
        .audit()
        .ssh_signed(&environment.id, &secret.to_string(), &to, proved);
    env_log.record(&environment.id, Event::allowed(What::Secret, subject));
    Ok(Json(api::SshSignature {
        signature: STANDARD.encode(signature),
    }))
}

async fn environment(
    State(ApiState {
        policy,
        nodes,
        egresses,
        environment_names,
        ..
    }): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> ApiResult<api::Environment> {
    let policy = read(&policy);
    let environment = identify(&policy, peer.ip())?;
    Ok(Json(environment_view(
        &policy,
        nodes.as_deref(),
        egresses.as_deref(),
        &environment_names,
        environment,
    )))
}

/// An environment as it and its approvers see it: the grants it holds now, the sets it may
/// ask for, its tailnet node if its definition gives it one, what it opens to other
/// environments, the ones it reaches itself, and the egresses it goes out through.
pub(crate) fn environment_view(
    policy: &PersistentPolicy,
    nodes: Option<&Nodes>,
    egresses: Option<&crate::egress::Egresses>,
    names: &crate::environment_names::EnvironmentNames,
    environment: &IsolatedEnvironment,
) -> api::Environment {
    // Under its name, if it has one: an identifier of the longest kind is no label.
    let serve = names
        .name_of(&environment.id)
        .filter(|_| !environment.serve.is_empty())
        .map(|name| api::Serve {
            name: name.to_string(),
            ports: environment
                .serve
                .iter()
                .map(|(port, to)| api::ServedPort {
                    port: *port,
                    to: to.to_string(),
                })
                .collect(),
        });
    let reaches = policy
        .reached_environments(environment, Timestamp::now())
        .into_iter()
        .filter_map(|reached| {
            Some(api::Reached {
                environment: reached.environment.id.to_string(),
                owner: reached.environment.owner.to_string(),
                name: names.name_of(&reached.environment.id)?.to_string(),
                ports: reached.ports,
            })
        })
        .collect();
    let tailnet = policy
        .definitions()
        .nodes
        .get(&environment.id)
        .map(|spec| api::TailnetNode {
            hostname: spec.hostname.clone(),
            addresses: nodes
                .and_then(|nodes| nodes.status(&environment.id))
                // The node's, once it is the node the definition names: by that name, with
                // those tags.
                .filter(|status| {
                    status.hostname == spec.hostname
                        && nodes.is_some_and(|nodes| status.tags == nodes.tags().of(spec))
                })
                .map(|status| status.addresses)
                .unwrap_or_default(),
            // Every tag the node registers with, when ProxyBox is on a tailnet; the
            // definition's own otherwise.
            tags: match nodes {
                Some(nodes) => nodes.tags().of(spec),
                None => spec.tags.iter().cloned().collect(),
            },
            forwards: spec
                .forwards
                .iter()
                .map(|forward| api::Forward {
                    port: forward.port,
                    to: forward.to.to_string(),
                })
                .collect(),
        });
    let granted_sets = policy
        .effective_grants(environment, Timestamp::now())
        .filter_map(|grant| match grant.provenance {
            mondenkind_core::Provenance::Static { permission_set, .. } => Some(permission_set),
            _ => None,
        })
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .filter_map(|id| policy.permission_set(&id).map(permission_set_view))
        .collect();
    let egress = policy.definitions().egress.get(&environment.id).cloned();
    let granted_egresses = policy.egresses(environment, Timestamp::now());
    let egresses = granted_egresses
        .iter()
        .chain(&egress)
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .map(|name| {
            let status = egresses.and_then(|egresses| egresses.current(name));
            api::Egress {
                name: name.to_string(),
                granted: granted_egresses.contains(name),
                up: status.as_ref().is_some_and(|status| status.up),
                reason: match &status {
                    Some(status) => status.reason.clone(),
                    None => Some("not configured on this ProxyBox".to_owned()),
                },
                exit_node: status.as_ref().and_then(|status| status.exit_node.clone()),
                proxy_port: status.and_then(|status| status.proxy_ports.first().copied()),
            }
        })
        .collect();
    api::Environment {
        egress: egress.map(|name| name.to_string()),
        egresses,
        id: environment.id.to_string(),
        owner: environment.owner.to_string(),
        approvers: policy
            .approvers(environment)
            .iter()
            .map(ToString::to_string)
            .collect(),
        groups: policy
            .groups(environment)
            .iter()
            .map(ToString::to_string)
            .collect(),
        granted_sets,
        // With the limit an approval has here: none for a set the owner may choose.
        requestable_sets: policy
            .requestable_sets(environment)
            .map(|set| api::PermissionSet {
                max_request_duration: policy.request_limit(environment, set).map(duration_to_span),
                ..permission_set_view(set)
            })
            .collect(),
        tailnet,
        serve,
        reaches,
    }
}

/// ProxyBox's host and port as the caller reached them, from the request's `Host`.
fn reached_at(headers: &axum::http::HeaderMap) -> Result<(String, u16), ApiError> {
    let value = headers
        .get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError::invalid("the request names no Host"))?;
    let authority: axum::http::uri::Authority = value
        .parse()
        .map_err(|_| ApiError::invalid(format!("Host {value:?} is not host[:port]")))?;
    Ok((
        authority.host().to_owned(),
        authority.port_u16().unwrap_or(80),
    ))
}

/// What the environment needs to set itself up: ProxyBox's listeners as reached, the git
/// hosts to rewrite (github.com, and the GitHub Enterprise Servers of the Apps its principals
/// declare), and the addresses on private networks the definitions grant it over raw TCP.
async fn setup(
    State(ApiState {
        policy,
        listeners,
        dist_dir,
        ..
    }): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: axum::http::HeaderMap,
) -> ApiResult<api::Setup> {
    let (host, api_port) = reached_at(&headers)?;
    let private_tcp = {
        let policy = read(&policy);
        let environment = identify(&policy, peer.ip())?;
        policy
            .private_tcp_addresses(environment, Timestamp::now())
            .into_iter()
            .map(|(address, ports)| api::PrivateTcp {
                address,
                ports: ports.parts(),
            })
            .collect()
    };
    // A few megabytes per build, read at each machine's setup (at boot, mostly).
    let cli_sha256 = tokio::task::spawn_blocking(move || crate::dist::digests(&dist_dir))
        .await
        .unwrap_or_default();
    Ok(Json(api::Setup {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        cli_sha256,
        ntp_port: listeners.ntp,
        host,
        api_port,
        forward_proxy_port: listeners.forward_proxy,
        transparent_tls_port: listeners.transparent_tls,
        transparent_http_port: listeners.transparent_http,
        tcp_addresses: listeners.tcp_addresses.clone(),
        tcp_transparent_port: listeners.tcp_transparent,
        cloudsql_port: listeners.cloudsql,
        private_tcp,
    }))
}

/// The environment variables the sets the environment holds declare, for `mondenkind env`.
/// A variable that stands for a secret names it; the value is read separately, so that
/// handing it out is recorded.
///
/// The answer carries an `ETag` that changes when the variables do, or the value of a secret
/// kept in a file that one of them stands for: `mondenkind watch` asks with `If-None-Match`
/// and reads the secrets again only when it changed. A minted token is not in it; its
/// expiry says when to read it again.
///
/// Asked with `Prefer: wait=<seconds>` as well (RFC 7240), the answer that would be "not
/// modified" waits until what the environment holds may have changed
/// ([`PersistentPolicy::changes`]: definitions applied, a request approved, revoked or
/// released) or the seconds have passed, at most [`ENV_MAX_WAIT`], and is then given as the
/// variables are by then. `mondenkind watch` thus hears of a change at once, and asks again
/// as soon as it has its answer. Such an answer says `Preference-Applied: wait=<seconds>`,
/// with the seconds it waits for: an older ProxyBox answers at once and says nothing, and
/// is asked again only after a while.
///
/// Every answer says the generation of the policy it is of (`Mondenkind-Generation`). A
/// question that says one, the generation of the answer the caller then looked at its git
/// and SSH configuration by, is not held when the policy was told of a change since: what
/// changed while the caller was not asking is not missed, though it left the variables as
/// they were.
///
/// What changes without the policy being told (a secret's file rewritten, an approval run
/// out) is seen when the seconds have passed.
async fn environment_env(
    State(ApiState { policy, .. }): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: axum::http::HeaderMap,
) -> Result<Response, ApiError> {
    let wait = preferred_wait(&headers);
    let unchanged = |tag: &str| {
        headers
            .get_all(axum::http::header::IF_NONE_MATCH)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(','))
            .any(|candidate| candidate.trim() == tag)
    };
    // The variables, their tag, and the generation of the policy they are of, read under one
    // lock: a change is told under the write lock.
    let current = |changes: &mut tokio::sync::watch::Receiver<u64>| {
        let policy = read(&policy);
        let generation = *changes.borrow_and_update();
        let environment = identify(&policy, peer.ip())?;
        let variables = declared_env(&policy, environment);
        let tag = env_tag(&policy, &variables);
        Ok::<_, ApiError>((variables, tag, generation))
    };
    let mut changes = read(&policy).changes();
    let (mut variables, mut tag, mut generation) = current(&mut changes)?;
    // What the policy was told since the generation the caller last looked at everything by
    // (`Mondenkind-Generation`), before it asked again, is not waited for: it is there.
    let told_since = seen_generation(&headers).is_some_and(|seen| seen != generation);
    if let Some(wait) = wait
        && unchanged(&tag)
        && !told_since
    {
        tokio::select! {
            Ok(()) = changes.changed() => {}
            () = tokio::time::sleep(wait) => {}
        }
        (variables, tag, generation) = current(&mut changes)?;
    }
    let mut response = if unchanged(&tag) {
        (StatusCode::NOT_MODIFIED, [(axum::http::header::ETAG, tag)]).into_response()
    } else {
        ([(axum::http::header::ETAG, tag)], Json(variables)).into_response()
    };
    response
        .headers_mut()
        .insert(GENERATION, axum::http::HeaderValue::from(generation));
    if let Some(wait) = wait {
        response.headers_mut().insert(
            axum::http::HeaderName::from_static("preference-applied"),
            axum::http::HeaderValue::try_from(format!("wait={}", wait.as_secs())).expect("digits"),
        );
    }
    Ok(response)
}

/// The header of `GET /v1/env` that says the generation of the policy
/// ([`PersistentPolicy::changes`]) an answer is of, and in a question the generation of the
/// answer the caller last looked at everything by.
const GENERATION: axum::http::HeaderName =
    axum::http::HeaderName::from_static("mondenkind-generation");

/// The generation the question says the caller last looked at everything by; none where it
/// says none that can be read.
fn seen_generation(headers: &axum::http::HeaderMap) -> Option<u64> {
    headers.get(GENERATION)?.to_str().ok()?.trim().parse().ok()
}

/// The longest `GET /v1/env` waits for a change.
const ENV_MAX_WAIT: std::time::Duration = std::time::Duration::from_secs(300);

/// How long the request would have an answer wait (`Prefer: wait=<seconds>`, RFC 7240), up
/// to [`ENV_MAX_WAIT`]; none where it says nothing of it, or no time at all.
fn preferred_wait(headers: &axum::http::HeaderMap) -> Option<std::time::Duration> {
    let seconds = headers
        .get_all(axum::http::HeaderName::from_static("prefer"))
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .find_map(|preference| {
            // A preference's own parameters follow `;`; `wait` has none.
            let preference = preference.split(';').next()?;
            let (name, value) = preference.split_once('=')?;
            name.trim()
                .eq_ignore_ascii_case("wait")
                .then(|| value.trim().trim_matches('"').parse::<u64>().ok())
                .flatten()
        })?;
    let wait = std::time::Duration::from_secs(seconds).min(ENV_MAX_WAIT);
    (!wait.is_zero()).then_some(wait)
}

/// The `ETag` of `GET /v1/env`: a keyed hash of the variables and of the values of the secrets
/// in files they stand for, as far as those are handed out. The key is ProxyBox's own and
/// made at start, so the tag says nothing about a value, and changes when ProxyBox restarts.
/// A secret that stops being readable changes it, so that whoever wrote its value into a
/// file asks again, is refused, and writes the file without it.
fn env_tag(policy: &PersistentPolicy, variables: &[api::EnvVariable]) -> String {
    use ring::hmac;
    use std::sync::OnceLock;

    static KEY: OnceLock<hmac::Key> = OnceLock::new();
    let key = KEY.get_or_init(|| {
        hmac::Key::generate(hmac::HMAC_SHA256, &ring::rand::SystemRandom::new())
            .expect("system randomness")
    });
    let mut context = hmac::Context::with_key(key);
    context.update(&serde_json::to_vec(variables).expect("plain data"));
    for secret in variables.iter().filter_map(|v| v.secret.as_deref()) {
        let secret = secret.parse::<SecretRef>().ok();
        let spec = secret
            .as_ref()
            .and_then(|secret| secrets::spec(policy, secret).ok());
        // Whether it is handed out at all, for the minted ones too, whose value is not here.
        let readable = spec.is_some_and(|spec| spec.readable && spec.kind.may_be_readable());
        let value = match (secret, spec) {
            (Some(secret), Some(spec)) if readable && !spec.kind.is_minted() => {
                secrets::read_value(&secret, spec).ok()
            }
            _ => None,
        };
        context.update(&[0, u8::from(readable)]);
        if let Some(value) = value {
            context.update(&[1]);
            context.update(value.expose().as_bytes());
        }
    }
    let tag = context.sign();
    format!(
        "\"{}\"",
        tag.as_ref()[..16]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    )
}

/// The variables the sets the environment holds give only to a command run with
/// `mondenkind secret exec`, which names the ones it wants; apart from `/v1/env`, so that
/// nothing that reads that one puts them into the environment as a whole.
async fn environment_exec_env(
    State(ApiState { policy, .. }): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> ApiResult<Vec<api::EnvVariable>> {
    let policy = read(&policy);
    let environment = identify(&policy, peer.ip())?;
    Ok(Json(declared_variables(&policy, environment, |set| {
        &set.exec_env
    })))
}

/// What the sets the environment holds declare as variables.
fn declared_env(
    policy: &PersistentPolicy,
    environment: &IsolatedEnvironment,
) -> Vec<api::EnvVariable> {
    declared_variables(policy, environment, |set| &set.env)
}

/// The variables of `table` in the sets the environment holds, a secret's named as the
/// principal's the set is bound to.
fn declared_variables(
    policy: &PersistentPolicy,
    environment: &IsolatedEnvironment,
    table: impl Fn(&PermissionSet) -> &std::collections::BTreeMap<String, mondenkind_core::EnvValue>,
) -> Vec<api::EnvVariable> {
    let mut variables = Vec::new();
    for (set, principal) in policy.held_sets(environment, Timestamp::now()) {
        for (name, value) in table(set) {
            let (value, secret) = match value {
                mondenkind_core::EnvValue::Literal(text) => (Some(text.clone()), None),
                mondenkind_core::EnvValue::Secret(secret_name) => {
                    let secret = match &principal {
                        Some(principal) => SecretRef::new(principal.clone(), secret_name.clone()),
                        None => match policy.resolve_declared_secret(environment, secret_name) {
                            Ok(secret) => secret,
                            Err(error) => {
                                warn!(environment = %environment.id, set = %set.id, %name, %error, "env: the secret cannot be named");
                                continue;
                            }
                        },
                    };
                    (None, Some(secret.to_string()))
                }
            };
            variables.push(api::EnvVariable {
                name: name.clone(),
                value,
                secret,
                from: format!("set:{}", set.id),
            });
        }
    }
    variables
}

/// The git configuration the sets the environment holds declare, for `mondenkind gitconfig`.
async fn environment_gitconfig(
    State(ApiState { policy, .. }): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> ApiResult<Vec<api::GitConfigEntry>> {
    let policy = read(&policy);
    let environment = identify(&policy, peer.ip())?;
    let entries = policy
        .held_sets(environment, Timestamp::now())
        .into_iter()
        .flat_map(|(set, _)| {
            set.gitconfig
                .iter()
                .map(move |(key, value)| api::GitConfigEntry {
                    key: key.clone(),
                    value: value.clone(),
                    from: format!("set:{}", set.id),
                })
        })
        .collect();
    Ok(Json(entries))
}

/// A shell script that installs the CLI from this ProxyBox and runs `mondenkind setup`:
/// `curl -fsS http://proxybox:8080/v1/bootstrap | sh -s -- [setup options]`. For any caller;
/// it holds nothing but where to fetch from.
async fn bootstrap(headers: axum::http::HeaderMap) -> Response {
    let (host, port) = match reached_at(&headers) {
        Ok(reached) => reached,
        Err(error) => return error.into_response(),
    };
    let api = format!("http://{host}:{port}");
    let script = format!(
        r#"#!/bin/sh
# mondenkind: the CLI from ProxyBox, then `mondenkind setup`, which sets this machine up to
# use it (CA, environment, redirects, relay, git, skills). Run as root.
#   curl -fsS {api}/v1/bootstrap | sh -s -- [setup options]
set -eu
API="${{MONDENKIND_API:-{api}}}"
arch=$(uname -m)
curl -fsS --retry 30 --retry-connrefused --retry-delay 2 "$API/v1/cli/linux/$arch" -o /usr/local/bin/mondenkind.new
chmod 755 /usr/local/bin/mondenkind.new
mv -f /usr/local/bin/mondenkind.new /usr/local/bin/mondenkind
MONDENKIND_API="$API" exec /usr/local/bin/mondenkind setup "$@"
"#
    );
    (
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "text/x-shellscript")],
        script,
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
pub(crate) struct LogQuery {
    /// Only entries seen within this long, such as `1h`; everything kept when absent.
    pub(crate) since: Option<String>,
}

/// What became of the environment's attempts, newest first, each judged against the policy
/// as it stands: granted by now, asked for already, or what to ask for.
async fn environment_log(
    State(ApiState {
        policy, env_log, ..
    }): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Query(query): Query<LogQuery>,
) -> ApiResult<Vec<api::LogEntry>> {
    let now = Timestamp::now();
    let since = match query.since.as_deref() {
        None => None,
        Some(text) => {
            let span: jiff::Span = text
                .parse()
                .map_err(|error| ApiError::invalid(format!("since: {error}")))?;
            let duration = crate::duration::span_to_duration(span)
                .map_err(|error| ApiError::invalid(format!("since: {error}")))?;
            Some(now - duration)
        }
    };
    let policy = read(&policy);
    let environment = identify(&policy, peer.ip())?;
    let entries = env_log.entries_at(&environment.id, since, now);
    Ok(Json(
        entries
            .iter()
            .map(|entry| log_view(&policy, environment, entry, now))
            .collect(),
    ))
}

fn log_view(
    policy: &PersistentPolicy,
    environment: &IsolatedEnvironment,
    entry: &crate::env_log::Entry,
    now: Timestamp,
) -> api::LogEntry {
    use crate::env_log::{Now, Outcome, What};

    api::LogEntry {
        outcome: match entry.outcome {
            Outcome::Refused => api::LogOutcome::Refused,
            Outcome::Failed => api::LogOutcome::Failed,
            Outcome::Allowed => api::LogOutcome::Allowed,
        },
        what: match entry.what {
            What::Dns => api::LogWhat::Dns,
            What::Connect => api::LogWhat::Connect,
            What::Http => api::LogWhat::Http,
            What::Mcp => api::LogWhat::Mcp,
            What::Secret => api::LogWhat::Secret,
            What::Gcp => api::LogWhat::Gcp,
            What::Jwt => api::LogWhat::Jwt,
            What::Ssh => api::LogWhat::Ssh,
            What::Upgrade => api::LogWhat::Upgrade,
        },
        target: entry.target.clone(),
        reason: entry.reason.clone(),
        count: entry.count,
        first: entry.first,
        last: entry.last,
        example: entry.example.clone(),
        now: match crate::env_log::judge(policy, environment, entry, now) {
            Now::Granted => api::LogNow::Granted,
            Now::Pending(request) => api::LogNow::Pending {
                request: request.to_string(),
            },
            Now::Requestable(sets) => api::LogNow::Requestable {
                sets: sets.iter().map(ToString::to_string).collect(),
            },
            Now::Ask(arguments) => api::LogNow::Ask { arguments },
            Now::Advice(advice) => api::LogNow::Advice { advice },
            Now::Nothing => api::LogNow::Nothing,
        },
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct GcpTokenQuery {
    /// The role the token is to carry.
    pub(crate) role: Option<String>,
}

fn gcp_not_configured() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        api::ErrorCode::Internal,
        "this ProxyBox issues no tokens for GCP; [gcp] is not configured",
    )
}

/// What the pool is told, and the roles the environment holds now.
async fn gcp_status(
    State(ApiState { policy, gcp, .. }): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> ApiResult<api::Gcp> {
    let gcp = gcp.ok_or_else(gcp_not_configured)?;
    let policy = read(&policy);
    let environment = identify(&policy, peer.ip())?;
    Ok(Json(api::Gcp {
        audience: gcp.audience().to_owned(),
        issuer: gcp.issuer().issuer().to_owned(),
        roles: policy
            .gcp_roles(environment, Timestamp::now())
            .iter()
            .map(ToString::to_string)
            .collect(),
    }))
}

/// A token for the environment, in a role it holds.
async fn gcp_token(
    State(ApiState {
        policy,
        gcp,
        env_log,
        ..
    }): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Query(query): Query<GcpTokenQuery>,
) -> ApiResult<api::GcpToken> {
    use crate::env_log::{Event, Subject, What};

    let gcp = gcp.ok_or_else(gcp_not_configured)?;
    let now = Timestamp::now();
    let policy = read(&policy);
    let environment = identify(&policy, peer.ip())?;
    let name = query
        .role
        .as_deref()
        .ok_or_else(|| ApiError::invalid("role is required: ?role=<role>"))?;
    let role = mondenkind_core::GcpRole::new(name)
        .map_err(|e| ApiError::invalid(format!("role {name:?}: {e}")))?;
    if !policy
        .check_gcp_role(&environment.id, &role, now)
        .is_allowed()
    {
        info!(environment = %environment.id, %peer, %role, "rejected: gcp role not held");
        env_log.record(
            &environment.id,
            Event::refused(What::Gcp, Subject::Gcp(role.clone()), "not granted"),
        );
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            api::ErrorCode::NotRequestable,
            format!("this environment does not hold the GCP role {role}"),
        ));
    }
    env_log.record(
        &environment.id,
        Event::allowed(What::Gcp, Subject::Gcp(role.clone())),
    );
    let issued = gcp.token(environment, &role, now).map_err(|error| {
        warn!(environment = %environment.id, %error, "the OIDC issuer failed");
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            api::ErrorCode::Internal,
            "the token could not be issued",
        )
    })?;
    info!(environment = %environment.id, %peer, %role, "gcp token issued");
    policy
        .audit()
        .token_issued(&environment.id, &format!("gcp:{role}"), "api");
    Ok(Json(api::GcpToken {
        token: issued.token,
        expires_at: issued.expires_at,
        role: role.to_string(),
    }))
}

/// The CA certificate, PEM encoded, for any caller that can reach the environment API.
#[derive(Debug, Deserialize)]
pub(crate) struct JwtTokenQuery {
    /// Whom the token is for.
    pub(crate) audience: Option<String>,
}

fn jwt_not_configured() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        api::ErrorCode::Internal,
        "this ProxyBox issues no tokens; [issuer] is not configured",
    )
}

fn injection_target(injection: &mondenkind_core::Injection) -> api::InjectionTarget {
    api::InjectionTarget {
        domain: injection.domain.to_string(),
        header: injection.header().to_owned(),
        paths: injection.paths(),
        methods: injection.methods(),
        always: injection.when() == mondenkind_core::InjectWhen::Always,
        placeholder: injection.placeholder(),
    }
}

/// Who signs the tokens, and the audiences the environment holds now with what a token for
/// each would say.
async fn jwt_status(
    State(ApiState { policy, jwt, .. }): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> ApiResult<api::Jwt> {
    let jwt = jwt.ok_or_else(jwt_not_configured)?;
    let now = Timestamp::now();
    let policy = read(&policy);
    let environment = identify(&policy, peer.ip())?;
    let audiences = policy
        .jwt_audiences(environment, now)
        .into_iter()
        .map(|audience| {
            let mut inject: Vec<api::InjectionTarget> = Vec::new();
            for grant in policy.jwt_grants(environment, now) {
                let Some(access) = grant.permission.jwt() else {
                    continue;
                };
                if access.audience != audience {
                    continue;
                }
                for target in access.inject.iter().map(injection_target) {
                    if !inject.contains(&target) {
                        inject.push(target);
                    }
                }
            }
            let mut view = api::JwtAudience {
                audience: audience.to_string(),
                claims: std::collections::BTreeMap::new(),
                sets: Vec::new(),
                inject,
                problem: None,
            };
            match policy.jwt_identity(&environment.id, &audience, now) {
                Ok(identity) => {
                    view.claims = identity
                        .claims
                        .iter()
                        .map(|(name, value)| {
                            let value = match value {
                                mondenkind_core::ClaimValue::Text(text) => {
                                    api::ClaimValue::Text(text.clone())
                                }
                                mondenkind_core::ClaimValue::List(items) => {
                                    api::ClaimValue::List(items.iter().cloned().collect())
                                }
                            };
                            (name.clone(), value)
                        })
                        .collect();
                    view.sets = identity.sets.iter().map(ToString::to_string).collect();
                }
                Err(denied) => view.problem = Some(denied.to_string()),
            }
            view
        })
        .collect();
    Ok(Json(api::Jwt {
        issuer: jwt.issuer().issuer().to_owned(),
        audiences,
    }))
}

/// A token saying who the environment is, for an audience it holds.
async fn jwt_token(
    State(ApiState {
        policy,
        jwt,
        env_log,
        ..
    }): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Query(query): Query<JwtTokenQuery>,
) -> ApiResult<api::JwtToken> {
    use crate::env_log::{Event, Subject, What};
    use mondenkind_core::JwtDenied;

    let jwt = jwt.ok_or_else(jwt_not_configured)?;
    let now = Timestamp::now();
    let policy = read(&policy);
    let environment = identify(&policy, peer.ip())?;
    let name = query
        .audience
        .as_deref()
        .ok_or_else(|| ApiError::invalid("audience is required: ?audience=<audience>"))?;
    let audience = mondenkind_core::JwtAudience::new(name)
        .map_err(|e| ApiError::invalid(format!("jwt: {e}")))?;
    let identity = match policy.jwt_identity(&environment.id, &audience, now) {
        Ok(identity) => identity,
        Err(JwtDenied::Conflict { claim }) => {
            warn!(environment = %environment.id, %peer, %audience, claim, "rejected: the sets held say different things in a claim of the token");
            env_log.record(
                &environment.id,
                Event::failed(
                    What::Jwt,
                    Subject::Jwt(audience.clone()),
                    format!("the sets held say different things in the claim {claim}"),
                )
                .advice("tell the owner: the permission sets contradict one another"),
            );
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                api::ErrorCode::Internal,
                format!(
                    "a token for {audience} cannot be made: the permission sets held say different things in the claim {claim}"
                ),
            ));
        }
        Err(JwtDenied::NotHeld | JwtDenied::UnknownEnvironment) => {
            info!(environment = %environment.id, %peer, %audience, "rejected: jwt audience not held");
            env_log.record(
                &environment.id,
                Event::refused(What::Jwt, Subject::Jwt(audience.clone()), "not granted"),
            );
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                api::ErrorCode::NotRequestable,
                format!("this environment holds no tokens for the audience {audience}"),
            ));
        }
    };
    let issued = jwt.token(&identity, now).map_err(|error| match error {
        crate::jwt::JwtError::GcpAudience => ApiError::new(
            StatusCode::FORBIDDEN,
            api::ErrorCode::NotRequestable,
            format!("no token is made for {audience}: {error}"),
        ),
        error => {
            warn!(environment = %environment.id, %error, "the issuer failed");
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                api::ErrorCode::Internal,
                "the token could not be issued",
            )
        }
    })?;
    env_log.record(
        &environment.id,
        Event::allowed(What::Jwt, Subject::Jwt(audience.clone())),
    );
    info!(environment = %environment.id, %peer, %audience, sets = ?identity.sets, "jwt issued");
    policy
        .audit()
        .token_issued(&environment.id, &format!("jwt:{audience}"), "api");
    Ok(Json(api::JwtToken {
        token: issued.token,
        expires_at: issued.expires_at,
        audience: audience.to_string(),
    }))
}

/// The issuer's public keys, for whoever checks its tokens. Nobody needs to be anyone to
/// read them: they are public, and say nothing about any environment.
async fn issuer_jwks(State(ApiState { jwt, .. }): State<ApiState>) -> Response {
    crate::jwt::jwks_response(jwt.as_deref())
}

/// The issuer's OpenID Connect discovery document.
async fn issuer_discovery(State(ApiState { jwt, .. }): State<ApiState>) -> Response {
    crate::jwt::discovery_response(jwt.as_deref())
}

async fn get_ca(State(ApiState { authority, .. }): State<ApiState>) -> Response {
    match authority {
        Some(authority) => (
            StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "application/x-pem-file")],
            authority.certificate_pem().to_owned(),
        )
            .into_response(),
        None => ApiError::new(
            StatusCode::NOT_FOUND,
            api::ErrorCode::Internal,
            "this ProxyBox has no certificate authority",
        )
        .into_response(),
    }
}

/// Every relayed MCP server the environment may use right now, with its tools.
async fn list_mcp_servers(
    State(ApiState { policy, .. }): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> ApiResult<Vec<api::McpServer>> {
    let policy = read(&policy);
    let environment = identify(&policy, peer.ip())?;
    let servers = policy
        .mcp_servers(environment, Timestamp::now())
        .into_iter()
        .filter_map(|(id, tools)| {
            let Some(spec) = policy.definitions().mcp_servers.get(&id) else {
                warn!(environment = %environment.id, server = %id, "granted MCP server is no longer declared");
                return None;
            };
            Some(api::McpServer {
                name: id.to_string(),
                path: format!("{}/mcp/{id}", api::VERSION_PREFIX),
                description: spec.description.clone(),
                tools: tools.names(),
            })
        })
        .collect();
    Ok(Json(servers))
}

/// Every secret the environment may use right now.
async fn list_secrets(
    State(ApiState { policy, .. }): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> ApiResult<Vec<api::SecretGrant>> {
    let policy = read(&policy);
    let environment = identify(&policy, peer.ip())?;
    let now = Timestamp::now();
    let grants = policy
        .secret_grants(environment, now)
        .filter_map(|grant| {
            let (secret, scope) = grant.permission.secret()?;
            let Some(spec) = policy.definitions().secret(&secret.owner, &secret.name) else {
                warn!(environment = %environment.id, %secret, "granted secret is no longer declared");
                return None;
            };
            Some(api::SecretGrant {
                name: secret.to_string(),
                kind: spec.kind.name().to_owned(),
                description: spec.description.clone(),
                scope: scope.clone(),
                source: secrets::source_of(&grant),
                expires_at: secrets::expiry_of(&grant),
                inject: grant
                    .permission
                    .injections()
                    .iter()
                    .map(injection_target)
                    .collect(),
                readable: spec.readable && spec.kind.may_be_readable(),
                temporary: secret.name.is_temporary(),
            })
        })
        .collect();
    Ok(Json(grants))
}

/// Gives back a temporary secret the environment holds, by its bare name or in full: the
/// request that brought it ends, as if revoked, and ProxyBox forgets the value. The request
/// as it now stands.
async fn release_secret(
    State(ApiState {
        policy,
        notifications,
        ..
    }): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(name): Path<String>,
) -> ApiResult<api::PermissionRequest> {
    let now = Timestamp::now();
    let mut policy = write(&policy);
    let environment = identify(&policy, peer.ip())?.clone();
    let not_held = || {
        ApiError::new(
            StatusCode::NOT_FOUND,
            api::ErrorCode::UnknownSecret,
            format!("this environment holds no temporary secret {name}"),
        )
    };
    let secret = if name.contains('/') {
        let secret = name
            .parse::<SecretRef>()
            .map_err(|e| ApiError::invalid(format!("secret {name:?}: {e}")))?;
        if secret.owner != environment.owner {
            return Err(not_held());
        }
        secret.name
    } else {
        mondenkind_core::SecretName::new(name.as_str())
            .map_err(|e| ApiError::invalid(format!("secret {name:?}: {e}")))?
    };
    if !secret.is_temporary() {
        return Err(ApiError::invalid(format!(
            "{name} is no temporary secret; only those are given back"
        )));
    }
    let id = policy
        .release_temporary_secret(&environment, &secret, now)?
        .ok_or_else(not_held)?;
    info!(environment = %environment.id, request = %id, %peer, secret = %secret, "temporary secret given back");
    notifications.changed(&id);
    Ok(Json(request_view(
        &policy,
        policy.request(&id).expect("given back just now"),
    )))
}

/// Whether ProxyBox can keep the value of a temporary secret declared now: only with a key
/// to seal it with (`[secrets] key_file`), and `vault` is that key, if there is one.
pub(crate) fn keeps_temporary_secrets(
    vault: Option<&crate::secrets::Vault>,
) -> Result<(), ApiError> {
    match vault {
        Some(_) => Ok(()),
        None => Err(ApiError::invalid(
            "this ProxyBox keeps no secrets ([secrets] key_file is not configured), so the value of a temporary secret could not be kept; ask the owner for a permission set",
        )),
    }
}

/// The value of one secret, by qualified reference or bare name.
async fn get_secret(
    State(ApiState {
        policy,
        github,
        env_log,
        ..
    }): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(name): Path<String>,
) -> ApiResult<api::SecretValue> {
    use crate::env_log::{Event, Subject, What};

    let now = Timestamp::now();
    // Looked up under the lock; the value may take a round trip to GitHub, or to whoever
    // supplies it, taken without it.
    let (secret, grant, spec, environment, supplies) = {
        let policy = read(&policy);
        let environment = identify(&policy, peer.ip())?;
        let (secret, grant) = match secrets::find_grant(&policy, environment, &name, now) {
            Ok(found) => found,
            Err(error) => {
                // A well-formed name nobody granted; a bare name is the owner's by the rule.
                let refused = match &error {
                    SecretError::NotFound(secrets::SecretRefError::NotGranted(secret)) => {
                        Some(secret.clone())
                    }
                    SecretError::Lookup(mondenkind_core::SecretLookupError::NotGranted(name)) => {
                        Some(mondenkind_core::SecretRef::new(
                            environment.owner.clone(),
                            name.clone(),
                        ))
                    }
                    _ => None,
                };
                if let Some(secret) = refused {
                    env_log.record(
                        &environment.id,
                        Event::refused(What::Secret, Subject::Secret(secret), "not granted"),
                    );
                }
                return Err(error.into());
            }
        };
        let spec = secrets::spec(&policy, &secret)?.clone();
        let supplies = policy.supplies().clone();
        (secret, grant, spec, environment.clone(), supplies)
    };
    let scope = grant
        .permission
        .secret()
        .map(|(_, scope)| scope.clone())
        .unwrap_or_default();
    let value = match secrets::resolve(&secret, &spec, &scope, &github, &supplies).await {
        Ok(value) => value,
        Err(error) => {
            let subject = Subject::Secret(secret.clone());
            let event = match &error {
                SecretError::NotReadable(_) => {
                    let hosts: Vec<String> = grant
                        .permission
                        .injections()
                        .iter()
                        .map(|injection| injection_target(injection).domain)
                        .collect();
                    let advice = if hosts.is_empty() {
                        "its owner did not make it readable, and no set you hold puts it into requests: tell the owner".to_owned()
                    } else {
                        format!(
                            "ProxyBox puts it into requests to {}; give tools the placeholder `mondenkind-injected` where they insist on a value",
                            hosts.join(", ")
                        )
                    };
                    Event::refused(What::Secret, subject, "not handed out").advice(advice)
                }
                SecretError::NeedsScope { reason, .. } => {
                    Event::refused(What::Secret, subject, "the scope does not name the account")
                        .advice(reason.clone())
                }
                _ if matches!(
                    spec.kind,
                    SecretKind::GithubApp(_) | SecretKind::GithubUser(_)
                ) =>
                {
                    Event::failed(What::Secret, subject, "token could not be minted")
                        .advice("tell the owner; ProxyBox's log has the details")
                }
                _ => Event::failed(What::Secret, subject, "secret is unavailable")
                    .advice("tell the owner; ProxyBox's log has the details"),
            };
            env_log.record(&environment.id, event);
            return Err(error.into());
        }
    };
    env_log.record(
        &environment.id,
        Event::allowed(What::Secret, Subject::Secret(secret.clone())),
    );
    secrets::record_hand_out(&read(&policy), &environment, &secret, now);
    let expires_at = match (secrets::expiry_of(&grant), value.expires_at) {
        (Some(grant), Some(token)) => Some(grant.min(token)),
        (grant, token) => grant.or(token),
    };
    Ok(Json(api::SecretValue {
        name: secret.to_string(),
        kind: spec.kind.name().to_owned(),
        value: value.secret.expose().to_owned(),
        expires_at,
    }))
}

async fn submit_request(
    State(ApiState {
        policy,
        notifications,
        approval_channel,
        ..
    }): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(body): Json<api::SubmitRequest>,
) -> Result<(StatusCode, Json<api::PermissionRequest>), ApiError> {
    let requested_for = body
        .requested_for
        .map(|span| span_to_duration(span).map_err(|e| ApiError::invalid(e.to_string())))
        .transpose()?;
    let id = RequestId::new(uuid::Uuid::new_v4().to_string()).expect("uuids are valid ids");

    let mut policy = write(&policy);
    let (environment, items) = {
        let environment = identify(&policy, peer.ip())?;
        let items = body
            .items
            .iter()
            .map(|item| requested_item(item, &policy, environment))
            .collect::<Result<Vec<_>, _>>()?;
        if items
            .iter()
            .any(|item| matches!(item, RequestedItem::TemporarySecret { .. }))
        {
            keeps_temporary_secrets(secrets::vault())?;
        }
        (environment.id.clone(), items)
    };
    let request = PermissionRequest::new(
        id.clone(),
        environment.clone(),
        items,
        body.reason,
        requested_for,
        Timestamp::now(),
    )
    .map_err(|e| ApiError::invalid(e.to_string()))?;
    // What the policy refuses is refused for the policy's reason. What it would take must
    // be one the approval channel shows whole: nobody is to decide what they were not
    // shown, and whoever asks hears of it at once, while nothing is recorded yet. The
    // channel is asked about the request as it will be posted; only the owner is missing,
    // who is written down when the request is recorded.
    policy.check_submission(&request)?;
    if let Some(channel) = &approval_channel
        && let Err(why) = channel.fits(&request_view(&policy, &request))
    {
        info!(%environment, %peer, channel = channel.name(), %why, "permission request refused: its approvers could not be shown it whole");
        return Err(ApiError::invalid(format!(
            "the request is too long to be shown to its approvers over {}: {why}",
            channel.name()
        )));
    }
    policy.submit_request(request)?;
    info!(%environment, request = %id, %peer, "permission request submitted");
    notifications.submitted(&id);
    let view = request_view(
        &policy,
        &policy.request(&id).expect("just inserted").clone(),
    );
    Ok((StatusCode::CREATED, Json(view)))
}

async fn list_own_requests(
    State(ApiState { policy, .. }): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> ApiResult<Vec<api::PermissionRequest>> {
    let policy = read(&policy);
    let environment = identify(&policy, peer.ip())?;
    Ok(Json(
        policy
            .requests_of(environment)
            .map(|request| request_view(&policy, request))
            .collect(),
    ))
}

async fn get_own_request(
    State(ApiState { policy, .. }): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(id): Path<String>,
) -> ApiResult<api::PermissionRequest> {
    let policy = read(&policy);
    let environment = identify(&policy, peer.ip())?;
    let request = find_request(&policy, &id)?;
    if !policy.is_request_of(environment, request) {
        // Not revealing other environments' requests, not even their existence: those of
        // other names, and those made under this name when it was another owner's.
        return Err(ApiError::unknown_request(&id));
    }
    Ok(Json(request_view(&policy, request)))
}

/// Gives back one of the environment's requests, approved and in force, once the work it was
/// for is done: what it grants stops applying at once, and the value of a temporary secret it
/// declares is forgotten. Another environment's request is unknown, as for
/// [`get_own_request`]; one not in force is refused, saying what it is. The request as it
/// now stands.
async fn release_request(
    State(ApiState {
        policy,
        notifications,
        ..
    }): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(id): Path<String>,
) -> ApiResult<api::PermissionRequest> {
    let now = Timestamp::now();
    let mut policy = write(&policy);
    // Who asks first, as for `GET /v1/requests/{id}`: an address of no environment's is told
    // so, whatever the id.
    let environment = identify(&policy, peer.ip())?.clone();
    let id = request_id(&id)?;
    policy.release_request(&id, &environment, now)?;
    info!(environment = %environment.id, request = %id, %peer, "permission request given back");
    notifications.changed(&id);
    Ok(Json(request_view(
        &policy,
        policy.request(&id).expect("given back just now"),
    )))
}

// ---- admin routes ----

#[derive(Debug, Deserialize)]
pub(crate) struct ListQuery {
    /// Only requests in this state, e.g. `pending`.
    pub(crate) state: Option<String>,
}

async fn list_all_requests(
    State(ApiState { policy, .. }): State<ApiState>,
    Query(query): Query<ListQuery>,
) -> ApiResult<Vec<api::PermissionRequest>> {
    let policy = read(&policy);
    let wanted = query.state.as_deref();
    Ok(Json(
        policy
            .requests()
            .filter(|request| wanted.is_none_or(|state| state_name(&request.state) == state))
            .map(|request| request_view(&policy, request))
            .collect(),
    ))
}

async fn get_any_request(
    State(ApiState { policy, .. }): State<ApiState>,
    Path(id): Path<String>,
) -> ApiResult<api::PermissionRequest> {
    let policy = read(&policy);
    let request = find_request(&policy, &id)?;
    Ok(Json(request_view(&policy, request)))
}

async fn approve(
    State(ApiState {
        policy,
        notifications,
        ..
    }): State<ApiState>,
    caller: Option<axum::Extension<AdminCaller>>,
    Path(id): Path<String>,
    Json(body): Json<api::ApproveRequest>,
) -> ApiResult<api::PermissionRequest> {
    let id = request_id(&id)?;
    let (by, via) = admin_decider(caller.as_deref(), body.by.as_deref())?;
    let now = Timestamp::now();
    let expires_at = body
        .expires_in
        .map(|span| span_to_duration(span).map_err(|e| ApiError::invalid(e.to_string())))
        .transpose()?
        .map(|duration| now + duration);
    let mut policy = write(&policy);
    policy.approve_request(&id, &by, now, expires_at, via)?;
    info!(request = %id, %by, ?expires_at, "permission request approved");
    notifications.changed(&id);
    Ok(Json(request_view(
        &policy,
        &policy.request(&id).expect("exists").clone(),
    )))
}

async fn deny(
    State(ApiState {
        policy,
        notifications,
        ..
    }): State<ApiState>,
    caller: Option<axum::Extension<AdminCaller>>,
    Path(id): Path<String>,
    Json(body): Json<api::DenyRequest>,
) -> ApiResult<api::PermissionRequest> {
    let id = request_id(&id)?;
    let (by, via) = admin_decider(caller.as_deref(), body.by.as_deref())?;
    let mut policy = write(&policy);
    policy.deny_request(&id, &by, Timestamp::now(), body.reason, via)?;
    info!(request = %id, %by, "permission request denied");
    notifications.changed(&id);
    Ok(Json(request_view(
        &policy,
        &policy.request(&id).expect("exists").clone(),
    )))
}

async fn revoke(
    State(ApiState {
        policy,
        notifications,
        ..
    }): State<ApiState>,
    caller: Option<axum::Extension<AdminCaller>>,
    Path(id): Path<String>,
    Json(body): Json<api::RevokeRequest>,
) -> ApiResult<api::PermissionRequest> {
    let id = request_id(&id)?;
    let (by, via) = admin_decider(caller.as_deref(), body.by.as_deref())?;
    let mut policy = write(&policy);
    policy.revoke_request(&id, &by, Timestamp::now(), via)?;
    info!(request = %id, %by, "permission request revoked");
    notifications.changed(&id);
    Ok(Json(request_view(
        &policy,
        &policy.request(&id).expect("exists").clone(),
    )))
}

/// The supplied secrets that requests are waiting for now; held for the first one as long as
/// the question says (`Prefer: wait=<seconds>`) when there is none.
async fn wanted_supplies(
    State(ApiState { policy, .. }): State<ApiState>,
    headers: axum::http::HeaderMap,
) -> Json<api::Supplies> {
    let supplies = read(&policy).supplies().clone();
    let wait = preferred_wait(&headers).unwrap_or_default();
    Json(api::Supplies {
        wanted: supplies
            .wanted(wait)
            .await
            .iter()
            .map(ToString::to_string)
            .collect(),
    })
}

/// Takes the value of a supplied secret, or word that there is none, for the requests that
/// wait for it. Values are for secrets the definitions say are supplied, and no others.
async fn supply(
    State(ApiState { policy, .. }): State<ApiState>,
    Path((owner, name)): Path<(String, String)>,
    Json(body): Json<api::Supply>,
) -> Result<StatusCode, ApiError> {
    let secret: SecretRef = format!("{owner}/{name}")
        .parse()
        .map_err(|e| ApiError::invalid(format!("secret {owner}/{name}: {e}")))?;
    let supplies = {
        let policy = read(&policy);
        let supplied = policy
            .definitions()
            .secret(&secret.owner, &secret.name)
            .is_some_and(|spec| spec.source == mondenkind_store::SecretSource::Supplied);
        if !supplied {
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                api::ErrorCode::UnknownSecret,
                format!("the definitions have no supplied secret {secret}"),
            ));
        }
        policy.supplies().clone()
    };
    match body {
        api::Supply::Value { value, good_for } => {
            let value = value.trim();
            if value.is_empty() {
                return Err(ApiError::invalid(format!("the value of {secret} is empty")));
            }
            let good_for = span_to_duration(good_for)
                .map_err(|e| ApiError::invalid(format!("good_for: {e}")))?;
            let until = Timestamp::now()
                .checked_add(good_for)
                .map_err(|e| ApiError::invalid(format!("good_for: {e}")))?;
            supplies.supply(&secret, secrets::Secret::new(value.to_owned()), until);
            info!(%secret, %until, "a secret's value was supplied");
        }
        api::Supply::Failed { failed } => {
            warn!(%secret, reason = %failed, "a secret's value could not be supplied");
            supplies.fail(&secret, failed);
        }
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Replaces every definition with the definitions file in the body (TOML, as written for
/// `mondenkind-proxybox apply`). The environments' tailnet nodes follow in the background.
/// What `GET /v1/audit` takes.
#[derive(Debug, Deserialize)]
pub(crate) struct AuditQuery {
    /// Only events last seen within this long, such as `24h`; a day when absent.
    pub(crate) since: Option<String>,
    /// Only one environment's.
    pub(crate) environment: Option<String>,
}

/// The audit trail, oldest first: decisions, definitions applied, secrets read and put into
/// requests, tokens issued. Counts not yet written are written first, so that it is current.
async fn audit_trail(
    State(ApiState { policy, .. }): State<ApiState>,
    Query(query): Query<AuditQuery>,
) -> ApiResult<Vec<mondenkind_store::AuditEvent>> {
    let now = Timestamp::now();
    let span: jiff::Span = query
        .since
        .as_deref()
        .unwrap_or("24h")
        .parse()
        .map_err(|error| ApiError::invalid(format!("since: {error}")))?;
    let duration = crate::duration::span_to_duration(span)
        .map_err(|error| ApiError::invalid(format!("since: {error}")))?;
    let environment = query
        .environment
        .as_deref()
        .map(mondenkind_core::EnvironmentId::new)
        .transpose()
        .map_err(|error| ApiError::invalid(format!("environment: {error}")))?;
    let (audit, store) = {
        let policy = read(&policy);
        (policy.audit().clone(), policy.store().clone())
    };
    if let Err(error) = audit.flush() {
        warn!(%error, "could not write the audit trail's counts before reading it");
    }
    let events = store
        .audit_since(now - duration, environment.as_ref())
        .map_err(|error| {
            warn!(%error, "could not read the audit trail");
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                api::ErrorCode::Internal,
                "the audit trail could not be read",
            )
        })?;
    Ok(Json(events))
}

async fn put_definitions(
    State(ApiState { policy, nodes, .. }): State<ApiState>,
    caller: Option<axum::Extension<AdminCaller>>,
    body: String,
) -> ApiResult<api::DefinitionsSummary> {
    let (via, actor) = match caller.as_deref() {
        Some(AdminCaller::Person(user)) => (Via::AdminApi, Some(user.clone())),
        Some(AdminCaller::Operator) | None => (Via::AdminOperator, None),
    };
    let definitions = DefinitionsFile::parse(&body)
        .map_err(|e| ApiError::invalid(e.to_string()))?
        .into_definitions()
        .map_err(|e| ApiError::invalid(e.to_string()))?;
    // A tag `[tailscale]` does not give an environment's node is the definitions' mistake,
    // said now rather than found when the node does not come up.
    if let Some(nodes) = &nodes {
        nodes
            .tags()
            .check(&definitions.nodes)
            .map_err(|e| ApiError::invalid(e.to_string()))?;
    }
    let mut policy = write(&policy);
    policy.replace_definitions(definitions, via, actor.as_ref())?;
    let definitions = policy.definitions();
    let (users, groups) =
        definitions
            .attachments
            .keys()
            .fold((0, 0), |(users, groups), principal| match principal {
                mondenkind_core::Principal::User(_) => (users + 1, groups),
                mondenkind_core::Principal::Group(_) => (users, groups + 1),
            });
    info!(
        permission_sets = definitions.permission_sets.len(),
        users,
        groups,
        environments = definitions.environments.len(),
        "definitions replaced over the admin API"
    );
    if let Some(nodes) = nodes {
        let wanted = Nodes::wanted(definitions);
        tokio::spawn(async move {
            nodes.sync(wanted).await;
        });
    }
    Ok(Json(api::DefinitionsSummary {
        permission_sets: definitions.permission_sets.len(),
        users,
        groups,
        environments: definitions.environments.len(),
    }))
}

// ---- conversions ----

pub(crate) fn request_id(value: &str) -> Result<RequestId, ApiError> {
    RequestId::new(value).map_err(|_| ApiError::unknown_request(value))
}

/// Who decides over the admin API, and through what: a person's own token decides as that
/// person, and a `by` naming someone else is refused; the operator's token decides as the
/// `by` given, which nothing checks and the audit trail says so (`admin-operator`). A router
/// without the guard (tests) is the operator's.
fn admin_decider(
    caller: Option<&AdminCaller>,
    by: Option<&str>,
) -> Result<(UserId, Via), ApiError> {
    match caller {
        Some(AdminCaller::Person(user)) => match by {
            Some(by) if by != user.as_str() => Err(ApiError::new(
                StatusCode::FORBIDDEN,
                api::ErrorCode::Unauthorized,
                format!(
                    "this token is {user}'s and decides as {user}; leave `by` out or name {user}"
                ),
            )),
            _ => Ok((user.clone(), Via::AdminApi)),
        },
        Some(AdminCaller::Operator) | None => {
            let by = by.ok_or_else(|| {
                ApiError::invalid("by: the operator's token decides as the user named in `by`")
            })?;
            Ok((user_id(by)?, Via::AdminOperator))
        }
    }
}

fn user_id(value: &str) -> Result<UserId, ApiError> {
    UserId::new(value).map_err(|e| ApiError::invalid(format!("user {value:?}: {e}")))
}

pub(crate) fn find_request<'a>(
    policy: &'a Policy,
    id: &str,
) -> Result<&'a PermissionRequest, ApiError> {
    policy
        .request(&request_id(id)?)
        .ok_or_else(|| ApiError::unknown_request(id))
}

/// Converts a requested item; a bare secret name is resolved over the secrets the
/// environment's principals declare, the owner's first.
fn requested_item(
    item: &api::RequestedItem,
    policy: &PersistentPolicy,
    environment: &IsolatedEnvironment,
) -> Result<RequestedItem, ApiError> {
    Ok(match item {
        api::RequestedItem::Set(id) => RequestedItem::Set(
            PermissionSetId::new(id)
                .map_err(|e| ApiError::invalid(format!("permission set {id:?}: {e}")))?,
        ),
        api::RequestedItem::Permission(api::Permission::Domain(written)) => {
            let matcher: DomainMatcher = written
                .parse()
                .map_err(|e| ApiError::invalid(format!("domain {written:?}: {e}")))?;
            RequestedItem::Permission(Permission::domain(matcher))
        }
        api::RequestedItem::Permission(api::Permission::Http {
            domain,
            methods,
            paths,
        }) => {
            let access = mondenkind_core::HttpAccess::from_parts(
                domain,
                methods.as_deref(),
                paths.as_deref(),
            )
            .map_err(|e| ApiError::invalid(format!("http {domain:?}: {e}")))?;
            RequestedItem::Permission(Permission::Http(access))
        }
        api::RequestedItem::Permission(api::Permission::Secret { name, scope }) => {
            // A temporary secret is declared with the request that brings it, and is the
            // environment's that declared it: never asked for, however written.
            let bare = name
                .rsplit_once('/')
                .map_or(name.as_str(), |(_, bare)| bare);
            if bare.starts_with(mondenkind_core::TEMPORARY_SECRET_PREFIX) {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    api::ErrorCode::NotRequestable,
                    format!(
                        "secret {name}: a name beginning with {} is a temporary secret's, which is declared (mondenkind request --temporary-secret) and not asked for",
                        mondenkind_core::TEMPORARY_SECRET_PREFIX
                    ),
                ));
            }
            let secret = if name.contains('/') {
                name.parse::<mondenkind_core::SecretRef>()
                    .map_err(|e| ApiError::invalid(format!("secret {name:?}: {e}")))?
            } else {
                let bare = mondenkind_core::SecretName::new(name)
                    .map_err(|e| ApiError::invalid(format!("secret {name:?}: {e}")))?;
                policy
                    .resolve_declared_secret(environment, &bare)
                    .map_err(|e| ApiError::from(SecretError::Lookup(e)))?
            };
            // Every kind takes the empty scope but an OAuth App's, which nothing lends.
            if let Some(spec) = policy.definitions().secret(&secret.owner, &secret.name)
                && let Err(error) = spec.kind.check_scope(scope)
            {
                return Err(ApiError::invalid(format!(
                    "secret {secret}: scope: {error}"
                )));
            }
            RequestedItem::Permission(Permission::Secret {
                secret,
                scope: scope.clone(),
                inject: Vec::new(),
                ssh: Vec::new(),
            })
        }
        api::RequestedItem::Permission(api::Permission::Mcp { server, tools }) => {
            let access = mondenkind_core::McpAccess::from_parts(server, tools.as_deref())
                .map_err(|e| ApiError::invalid(format!("mcp {server:?}: {e}")))?;
            if !policy
                .definitions()
                .mcp_servers
                .contains_key(&access.server)
            {
                return Err(ApiError::invalid(format!(
                    "mcp {server:?}: no such MCP server"
                )));
            }
            RequestedItem::Permission(Permission::Mcp(access))
        }
        api::RequestedItem::Permission(api::Permission::Tcp { domain, ports }) => {
            let access = mondenkind_core::TcpAccess::from_parts(domain, ports)
                .map_err(|e| ApiError::invalid(format!("tcp {domain:?}: {e}")))?;
            crate::check_requested_tcp_address(&access)
                .map_err(|e| ApiError::invalid(format!("tcp: {e}")))?;
            RequestedItem::Permission(Permission::Tcp(access))
        }
        api::RequestedItem::Permission(api::Permission::Gcp { role }) => {
            let role = mondenkind_core::GcpRole::new(role.as_str())
                .map_err(|e| ApiError::invalid(format!("gcp role {role:?}: {e}")))?;
            RequestedItem::Permission(Permission::Gcp(role))
        }
        api::RequestedItem::Permission(api::Permission::GcpHost { domain }) => {
            let domain = domain
                .parse::<DomainMatcher>()
                .map_err(|e| ApiError::invalid(format!("gcp host {domain:?}: {e}")))?;
            RequestedItem::Permission(Permission::GcpHost(domain))
        }
        api::RequestedItem::Permission(api::Permission::Jwt { audience }) => {
            let audience = mondenkind_core::JwtAudience::new(audience.as_str())
                .map_err(|e| ApiError::invalid(format!("jwt: {e}")))?;
            RequestedItem::Permission(Permission::Jwt(mondenkind_core::JwtAccess::plain(audience)))
        }
        // Read as written; the policy is what refuses it, as it would from anywhere.
        api::RequestedItem::Permission(api::Permission::Environment {
            owner,
            environment,
            ports,
        }) => {
            let access = mondenkind_core::EnvironmentAccess::from_parts(
                owner,
                environment.as_deref(),
                ports,
            )
            .map_err(|e| ApiError::invalid(format!("environment: {e}")))?;
            RequestedItem::Permission(Permission::Environment(access))
        }
        api::RequestedItem::Permission(api::Permission::Cloudsql { instance }) => {
            let instance = instance
                .parse::<mondenkind_core::CloudSqlInstance>()
                .map_err(|e| ApiError::invalid(format!("cloudsql: {e}")))?;
            RequestedItem::Permission(Permission::CloudSql(instance))
        }
        // Read as written too, and refused by the policy likewise.
        api::RequestedItem::Permission(api::Permission::Warpgate { role }) => {
            let role = mondenkind_core::WarpgateRole::new(role.as_str())
                .map_err(|e| ApiError::invalid(format!("warpgate: {e}")))?;
            RequestedItem::Permission(Permission::Warpgate(role))
        }
        api::RequestedItem::Permission(api::Permission::Egress { name }) => {
            let name = mondenkind_core::EgressName::new(name.as_str())
                .map_err(|e| ApiError::invalid(format!("egress: {e}")))?;
            RequestedItem::Permission(Permission::Egress(name))
        }
        // Read as written; what makes a declaration one to take is the policy's to say.
        api::RequestedItem::TemporarySecret {
            name,
            readable,
            inject,
        } => {
            let secret = mondenkind_core::SecretName::new(name.as_str())
                .map_err(|e| ApiError::invalid(format!("temporary secret {name:?}: {e}")))?;
            let inject = inject
                .iter()
                .map(|target| {
                    mondenkind_core::Injection::from_parts(
                        &target.domain,
                        &target.header,
                        target.format.as_deref(),
                    )
                    .map_err(|e| {
                        ApiError::invalid(format!(
                            "temporary secret {name}: inject {} {}: {e}",
                            target.domain, target.header
                        ))
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            RequestedItem::TemporarySecret {
                secret,
                readable: *readable,
                inject,
            }
        }
    })
}

fn item_view(item: &RequestedItem) -> api::RequestedItem {
    match item {
        RequestedItem::Set(id) => api::RequestedItem::Set(id.to_string()),
        RequestedItem::Permission(Permission::Http(access)) => {
            let (domain, methods, paths) = access.parts();
            api::RequestedItem::Permission(if access.is_unrestricted() {
                api::Permission::Domain(domain)
            } else {
                api::Permission::Http {
                    domain,
                    methods,
                    paths,
                }
            })
        }
        RequestedItem::Permission(Permission::Mcp(access)) => {
            let (server, tools) = access.parts();
            api::RequestedItem::Permission(api::Permission::Mcp { server, tools })
        }
        RequestedItem::Permission(Permission::Tcp(access)) => {
            let (domain, ports) = access.parts();
            api::RequestedItem::Permission(api::Permission::Tcp { domain, ports })
        }
        RequestedItem::Permission(Permission::Gcp(role)) => {
            api::RequestedItem::Permission(api::Permission::Gcp {
                role: role.to_string(),
            })
        }
        RequestedItem::Permission(Permission::GcpHost(domain)) => {
            api::RequestedItem::Permission(api::Permission::GcpHost {
                domain: domain.to_string(),
            })
        }
        RequestedItem::Permission(Permission::Jwt(access)) => {
            api::RequestedItem::Permission(api::Permission::Jwt {
                audience: access.audience.to_string(),
            })
        }
        RequestedItem::Permission(Permission::Secret { secret, scope, .. }) => {
            api::RequestedItem::Permission(api::Permission::Secret {
                name: secret.to_string(),
                scope: scope.clone(),
            })
        }
        RequestedItem::Permission(Permission::Environment(access)) => {
            let (owner, environment, ports) = access.parts();
            api::RequestedItem::Permission(api::Permission::Environment {
                owner,
                environment,
                ports,
            })
        }
        RequestedItem::Permission(Permission::Warpgate(role)) => {
            api::RequestedItem::Permission(api::Permission::Warpgate {
                role: role.to_string(),
            })
        }
        RequestedItem::Permission(Permission::Egress(name)) => {
            api::RequestedItem::Permission(api::Permission::Egress {
                name: name.to_string(),
            })
        }
        RequestedItem::Permission(Permission::CloudSql(instance)) => {
            api::RequestedItem::Permission(api::Permission::Cloudsql {
                instance: instance.to_string(),
            })
        }
        RequestedItem::TemporarySecret {
            secret,
            readable,
            inject,
        } => api::RequestedItem::TemporarySecret {
            name: secret.to_string(),
            readable: *readable,
            inject: inject
                .iter()
                .map(|injection| api::Injection {
                    domain: injection.domain.to_string(),
                    header: injection.header().to_owned(),
                    format: Some(injection.format()),
                })
                .collect(),
        },
    }
}

fn state_view(state: &RequestState) -> api::RequestState {
    match state {
        RequestState::Pending => api::RequestState::Pending,
        RequestState::Approved { by, at, expires_at } => api::RequestState::Approved {
            by: by.to_string(),
            at: *at,
            expires_at: *expires_at,
        },
        RequestState::Denied { by, at, reason } => api::RequestState::Denied {
            by: by.to_string(),
            at: *at,
            denial_reason: reason.clone(),
        },
        RequestState::Expired => api::RequestState::Expired,
        RequestState::Revoked { by, at } => api::RequestState::Revoked {
            by: by.to_string(),
            at: *at,
        },
        RequestState::Released { at } => api::RequestState::Released { at: *at },
    }
}

pub(crate) fn state_name(state: &RequestState) -> &'static str {
    match state {
        RequestState::Pending => "pending",
        RequestState::Approved { .. } => "approved",
        RequestState::Denied { .. } => "denied",
        RequestState::Expired => "expired",
        RequestState::Revoked { .. } => "revoked",
        RequestState::Released { .. } => "released",
    }
}

pub(crate) fn request_view(policy: &Policy, request: &PermissionRequest) -> api::PermissionRequest {
    api::PermissionRequest {
        id: request.id.to_string(),
        environment: request.environment.to_string(),
        owner: request.owner.as_ref().map(ToString::to_string),
        items: request.items.iter().map(item_view).collect(),
        reason: request.reason.clone(),
        requested_for: request.requested_for.map(duration_to_span),
        requested_at: request.requested_at,
        max_duration: policy.max_approval_duration(request).map(duration_to_span),
        state: state_view(&request.state),
    }
}

fn permission_set_view(set: &PermissionSet) -> api::PermissionSet {
    api::PermissionSet {
        id: set.id.to_string(),
        description: set.description.clone(),
        max_request_duration: set.max_request_duration.map(duration_to_span),
    }
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::{Request, header};
    use http_body_util::BodyExt;
    use jiff::SignedDuration;
    use mondenkind_core::{Attachment, DomainName, EnvironmentId, Principal, RequestLimits};
    use serde_json::{Value, json};
    use std::collections::BTreeMap;
    use std::net::Ipv4Addr;
    use tower::ServiceExt;

    use super::*;

    const DEV_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 5);
    const STRANGER_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 6);

    /// alice owns `dev` (10.0.0.5): granted `web` (example.com), may request `prod`
    /// (prod.example.net, max 1h); bob owns `other`.
    fn policy() -> SharedPolicy {
        let alice = Principal::User(UserId::new("alice").unwrap());
        let bob = Principal::User(UserId::new("bob").unwrap());
        let set = |id: &str, domain: &str| {
            PermissionSet::new(
                PermissionSetId::new(id).unwrap(),
                vec![Permission::domain(DomainMatcher::Suffix(
                    DomainName::parse(domain).unwrap(),
                ))],
            )
        };
        let mut prod = set("prod", "prod.example.net");
        prod.description = "Production".into();
        prod.max_request_duration = Some(SignedDuration::from_hours(1));
        let mut dev = IsolatedEnvironment::new(EnvironmentId::new("dev").unwrap(), alice.clone());
        dev.addresses
            .insert(format!("{DEV_IP}/32").parse().unwrap());
        let mut other = IsolatedEnvironment::new(EnvironmentId::new("other").unwrap(), bob.clone());
        other.addresses.insert("10.0.0.7/32".parse().unwrap());
        let mut policy = Policy::new(
            vec![set("web", "example.com"), prod],
            BTreeMap::from([
                (
                    alice,
                    Attachment {
                        granted: vec![PermissionSetId::new("web").unwrap()],
                        requestable: vec![PermissionSetId::new("prod").unwrap()],
                        selectable: Vec::new(),
                    },
                ),
                (bob, Attachment::default()),
            ]),
            vec![dev, other],
        )
        .unwrap();
        policy.set_request_limits(RequestLimits {
            pending_timeout: SignedDuration::from_hours(1),
            default_max_duration: Some(SignedDuration::from_mins(30)),
            ..RequestLimits::default()
        });
        crate::state::shared_in_memory(policy)
    }

    /// alice (secret `token` in a temp file) owns `dev`, which also uses groups `infra` and
    /// `data`; both declare `shared` and grant it through `cloud`. alice's `vault` set grants
    /// `token`; `missing` is granted but its file does not exist.
    fn policy_with_secrets() -> (SharedPolicy, std::path::PathBuf) {
        policy_with_secrets_where(true)
    }

    /// The same, with alice's `token` readable or not.
    fn policy_with_secrets_where(token_readable: bool) -> (SharedPolicy, std::path::PathBuf) {
        use mondenkind_core::{GroupId, SecretName, SecretParameter};
        use mondenkind_store::{Definitions, SecretKind, SecretSource, SecretSpec, Secrets};

        let dir = std::env::temp_dir().join(format!(
            "mondenkind-api-secrets-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("token"), "ghp_secret\n").unwrap();
        std::fs::write(dir.join("shared"), "s3cret").unwrap();

        let alice = Principal::User(UserId::new("alice").unwrap());
        let infra = Principal::Group(GroupId::new("infra").unwrap());
        let data = Principal::Group(GroupId::new("data").unwrap());
        let secret_set = |id: &str, name: &str| {
            let mut set = PermissionSet::new(PermissionSetId::new(id).unwrap(), Vec::new());
            set.secrets
                .push(SecretParameter::new(SecretName::new(name).unwrap()));
            if id == "vault" {
                // What the set says the environment should have: the token as a variable, an
                // address, and a line of git configuration.
                set.env.insert(
                    "VAULT_TOKEN".into(),
                    mondenkind_core::EnvValue::Secret(SecretName::new(name).unwrap()),
                );
                set.env.insert(
                    "VAULT_ADDR".into(),
                    mondenkind_core::EnvValue::Literal("https://vault.example.com".into()),
                );
                set.gitconfig.insert(
                    "url.https://github.com/.insteadOf".into(),
                    "git@github.com:".into(),
                );
                // And for a command run with `mondenkind secret exec` alone.
                set.exec_env.insert(
                    "VAULT_ROOT_TOKEN".into(),
                    mondenkind_core::EnvValue::Secret(SecretName::new(name).unwrap()),
                );
                set.exec_env.insert(
                    "VAULT_NAMESPACE".into(),
                    mondenkind_core::EnvValue::Literal("admin".into()),
                );
            }
            set
        };
        let mut dev = IsolatedEnvironment::new(EnvironmentId::new("dev").unwrap(), alice.clone());
        dev.addresses
            .insert(format!("{DEV_IP}/32").parse().unwrap());
        dev.additional_groups.extend([
            GroupId::new("infra").unwrap(),
            GroupId::new("data").unwrap(),
        ]);
        let spec = |file: &str, kind: SecretKind| SecretSpec {
            kind,
            source: SecretSource::File(dir.join(file)),
            description: format!("{file} secret"),
            readable: true,
        };
        let definitions = Definitions {
            permission_sets: vec![
                secret_set("vault", "token"),
                secret_set("cloud", "shared"),
                secret_set("broken", "missing"),
            ],
            attachments: BTreeMap::from([
                (
                    alice.clone(),
                    Attachment {
                        granted: vec![
                            PermissionSetId::new("vault").unwrap(),
                            PermissionSetId::new("broken").unwrap(),
                        ],
                        requestable: Vec::new(),
                        selectable: Vec::new(),
                    },
                ),
                (
                    infra.clone(),
                    Attachment {
                        granted: vec![PermissionSetId::new("cloud").unwrap()],
                        requestable: Vec::new(),
                        selectable: Vec::new(),
                    },
                ),
                (
                    data.clone(),
                    Attachment {
                        granted: vec![PermissionSetId::new("cloud").unwrap()],
                        requestable: Vec::new(),
                        selectable: Vec::new(),
                    },
                ),
            ]),
            environments: vec![dev],
            contacts: BTreeMap::new(),
            group_contacts: BTreeMap::new(),
            mcp_servers: BTreeMap::new(),
            members: BTreeMap::new(),
            additional_groups: BTreeMap::new(),
            nodes: BTreeMap::new(),
            kubernetes_namespaces: BTreeMap::new(),
            secrets: BTreeMap::from([
                (
                    alice,
                    Secrets::from([
                        (
                            SecretName::new("token").unwrap(),
                            SecretSpec {
                                readable: token_readable,
                                ..spec("token", SecretKind::GithubToken)
                            },
                        ),
                        (
                            SecretName::new("missing").unwrap(),
                            spec("missing", SecretKind::Opaque),
                        ),
                    ]),
                ),
                (
                    infra,
                    Secrets::from([(
                        SecretName::new("shared").unwrap(),
                        spec("shared", SecretKind::Opaque),
                    )]),
                ),
                (
                    data,
                    // Kept for ProxyBox to put into requests: never handed out.
                    Secrets::from([(
                        SecretName::new("shared").unwrap(),
                        SecretSpec {
                            readable: false,
                            ..spec("shared", SecretKind::Opaque)
                        },
                    )]),
                ),
            ]),
            egress: BTreeMap::new(),
            request_rules: Vec::new(),
        };
        let policy = definitions.policy().unwrap();
        (
            crate::state::shared_in_memory_with(policy, definitions),
            dir,
        )
    }

    fn state(policy: &SharedPolicy) -> ApiState {
        let github = std::sync::Arc::new(crate::github::tests::test_minter());
        ApiState {
            policy: policy.clone(),
            notifications: Notifications::none(),
            approval_channel: None,
            authority: None,
            injector: std::sync::Arc::new(crate::http::PolicyRequestHandler::new(
                policy.clone(),
                github.clone(),
            )),
            github,
            mcp: std::sync::Arc::new(crate::mcp::Relay::new().unwrap()),
            nodes: None,
            dist_dir: std::path::PathBuf::from("/nonexistent"),
            env_log: std::sync::Arc::new(crate::env_log::EnvLog::new()),
            gcp: None,
            jwt: None,
            listeners: Listeners::default(),
            environment_names: Default::default(),
            warpgate: None,
            egresses: None,
        }
    }

    #[tokio::test]
    async fn environments_show_the_egresses_they_go_out_through() {
        use mondenkind_tailnet::fake::FakeTailnet;

        // `dev` names vultr-sgp, which it may only ask for, and holds jp.
        let policy = crate::access::tests::policy_going_out(Some("vultr-sgp"), &["jp"]);
        // Without a tailnet, no egress is configured.
        let router = environment_router(state(&policy));
        let (_, json) = call(router, DEV_IP, "GET", "/v1/environment", None).await;
        assert_eq!(json["egress"], "vultr-sgp");
        assert_eq!(
            json["egresses"],
            json!([
                {"name": "jp", "granted": true, "up": false, "reason": "not configured on this ProxyBox"},
                {"name": "vultr-sgp", "granted": false, "up": false, "reason": "not configured on this ProxyBox"},
            ])
        );

        // With jp declared, up, and a port of its own.
        let tailnet = std::sync::Arc::new(FakeTailnet::new());
        tailnet.set_exit_node("jp-exit", Ok(()));
        let mut spec = crate::egress::tests::spec("jp", "jp-exit");
        spec.proxy_ports = vec![3129];
        let egresses = std::sync::Arc::new(crate::egress::Egresses::new(
            tailnet.clone(),
            tailnet.clone(),
            "tag:mondenkind-egress".into(),
            vec![spec],
        ));
        egresses.join_missing().await;
        egresses.look().await;
        let router = environment_router(ApiState {
            egresses: Some(egresses),
            ..state(&policy)
        });
        let (_, json) = call(router, DEV_IP, "GET", "/v1/environment", None).await;
        assert_eq!(
            json["egresses"][0],
            json!({"name": "jp", "granted": true, "up": true, "exit_node": "jp-exit.fake.ts.net", "proxy_port": 3129})
        );
    }

    #[tokio::test]
    async fn environments_show_their_tailnet_node() {
        use mondenkind_store::{Definitions, NodeSpec};
        use mondenkind_tailnet::fake::FakeTailnet;

        let core = (**read(&policy())).clone();
        let mut definitions = Definitions::default();
        definitions.nodes.insert(
            EnvironmentId::new("dev").unwrap(),
            NodeSpec {
                hostname: "dev".into(),
                forwards: vec![mondenkind_store::Forward {
                    port: 22,
                    to: "10.0.0.5:22".parse().unwrap(),
                }],
                tags: ["tag:team-a".to_owned()].into(),
            },
        );
        let policy = crate::state::shared_in_memory_with(core, definitions);

        // Without a tailnet the node is known by name only, and by the tags of its own.
        let router = environment_router(state(&policy));
        let (_, json) = call(router, DEV_IP, "GET", "/v1/environment", None).await;
        assert_eq!(
            json["tailnet"],
            json!({"hostname": "dev", "addresses": [], "forwards": [{"port": 22, "to": "10.0.0.5:22"}], "tags": ["tag:team-a"]})
        );

        // Once the nodes are synced its addresses are there, and every tag it carries.
        let tailnet = std::sync::Arc::new(FakeTailnet::new());
        let nodes = std::sync::Arc::new(Nodes::new(
            tailnet.clone(),
            tailnet.clone(),
            crate::tailnet::EnvironmentTags::new(
                "tag:mondenkind-env",
                "tag:mondenkind",
                ["tag:team-a".to_owned()],
            ),
            "mondenkind".into(),
            policy.clone(),
        ));
        let wanted = Nodes::wanted(read(&policy).definitions());
        nodes.sync(wanted).await;
        let state = ApiState {
            nodes: Some(nodes.clone()),
            dist_dir: std::path::PathBuf::from("/nonexistent"),
            ..state(&policy)
        };
        let router = environment_router(state.clone());
        let (_, json) = call(router, DEV_IP, "GET", "/v1/environment", None).await;
        assert_eq!(json["tailnet"]["hostname"], "dev");
        assert_eq!(json["tailnet"]["addresses"].as_array().unwrap().len(), 2);
        assert_eq!(
            json["tailnet"]["tags"],
            json!(["tag:mondenkind-env", "tag:team-a"])
        );

        // Until the node carries the tags its definition names, as it does once it has
        // joined again with them, its addresses are not shown: they are not that node's yet.
        let mut retagged = read(&policy).definitions().clone();
        retagged
            .nodes
            .get_mut(&EnvironmentId::new("dev").unwrap())
            .unwrap()
            .tags
            .insert("tag:db-reader".to_owned());
        let retagged = crate::state::shared_in_memory_with((**read(&policy)).clone(), retagged);
        let router = environment_router(ApiState {
            policy: retagged,
            ..state.clone()
        });
        let (_, json) = call(router, DEV_IP, "GET", "/v1/environment", None).await;
        assert_eq!(json["tailnet"]["addresses"], json!([]));
        assert_eq!(
            json["tailnet"]["tags"],
            json!(["tag:mondenkind-env", "tag:db-reader", "tag:team-a"])
        );

        // Definitions that give a node a tag [tailscale] does not, or ProxyBox's own, are
        // refused, and nothing changes.
        for (tags, says) in [
            ("tag:team-b", "not among [tailscale] environment_extra_tags"),
            ("tag:mondenkind", "ProxyBox's own"),
        ] {
            let request = Request::builder()
                .method("PUT")
                .uri("/v1/definitions")
                .header(header::CONTENT_TYPE, "application/toml")
                .body(Body::from(format!(
                    "[users.alice]\n[environments.dev]\nowner = \"user:alice\"\n\
                     addresses = [\"10.0.0.5/32\"]\ntailnet = {{ hostname = \"dev\", tags = [\"{tags}\"] }}\n",
                )))
                .unwrap();
            let response = admin_router(state.clone()).oneshot(request).await.unwrap();
            assert_eq!(
                response.status(),
                StatusCode::UNPROCESSABLE_ENTITY,
                "{tags}"
            );
            let body = response.into_body().collect().await.unwrap().to_bytes();
            let body = String::from_utf8_lossy(&body);
            assert!(
                body.contains("environment dev: tag ") && body.contains(says),
                "{body}"
            );
        }
        assert_eq!(
            read(&policy).definitions().nodes[&EnvironmentId::new("dev").unwrap()].tags,
            std::collections::BTreeSet::from(["tag:team-a".to_owned()])
        );
        assert!(tailnet.left().is_empty());

        // Replacing the definitions renames the node, in the background.
        let request = Request::builder()
            .method("PUT")
            .uri("/v1/definitions")
            .header(header::CONTENT_TYPE, "application/toml")
            .body(Body::from(
                "[users.alice]\n[environments.dev]\nowner = \"user:alice\"\n\
                 addresses = [\"10.0.0.5/32\"]\ntailnet = { hostname = \"dev-2\" }\n",
            ))
            .unwrap();
        let response = admin_router(state).oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let dev = EnvironmentId::new("dev").unwrap();
        for _ in 0..100 {
            if nodes
                .status(&dev)
                .is_some_and(|status| status.hostname == "dev-2")
            {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(nodes.status(&dev).unwrap().hostname, "dev-2");
        assert_eq!(tailnet.left().len(), 1);
    }

    #[tokio::test]
    async fn the_ca_certificate_is_served_as_pem() {
        let policy = policy();
        let (status, json) = env(&policy, DEV_IP, "GET", "/v1/ca", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{json}");

        let authority = std::sync::Arc::new(mondenkind_tls::Authority::ephemeral().unwrap());
        let router = environment_router(ApiState {
            authority: Some(authority.clone()),
            ..state(&policy)
        });
        let (status, body) = call(router, DEV_IP, "GET", "/v1/ca", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, Value::String(authority.certificate_pem().to_owned()));
    }

    /// The setup lists the addresses on private networks that the definitions grant the
    /// environment that asks, or let it ask for, so that its rules lead those to the relay;
    /// another environment's are not its own to know.
    #[tokio::test]
    async fn setup_lists_the_private_addresses_the_definitions_grant_the_environment() {
        let definitions = crate::definitions::DefinitionsFile::parse(
            r#"
[permission_sets.tool]
tcp = [{ domain = "192.168.10.5", ports = [8888] }, { domain = "93.184.216.34", ports = [1337] }]

[permission_sets.lab]
tcp = [{ domain = "10.1.2.3", ports = [22, "6000-6010"] }]

[permission_sets.theirs]
tcp = [{ domain = "172.16.0.9", ports = [5432] }]

[users.alice]
permission_sets = ["tool"]
requestable_permission_sets = ["lab"]

[users.bob]
permission_sets = ["theirs"]

[environments.dev]
owner = "user:alice"
addresses = ["10.0.0.5/32"]
"#,
        )
        .unwrap()
        .into_definitions()
        .unwrap();
        let policy =
            crate::state::shared_in_memory_with(definitions.policy().unwrap(), definitions);
        let mut request = Request::builder()
            .method("GET")
            .uri("/v1/setup")
            .header("host", "10.43.0.53:8080")
            .body(Body::empty())
            .unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from((DEV_IP, 40000))));
        let response = environment_router(state(&policy))
            .oneshot(request)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let json: Value =
            serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(
            json["private_tcp"],
            json!([
                {"address": "10.1.2.3", "ports": ["22", "6000-6010"]},
                {"address": "192.168.10.5", "ports": ["8888"]},
            ]),
            "{json}"
        );
    }

    #[tokio::test]
    async fn setup_tells_where_proxybox_was_reached_and_what_it_listens_on() {
        let (policy, _key) = policy_with_secrets();
        let state = ApiState {
            listeners: Listeners {
                forward_proxy: Some(3128),
                ntp: Some(123),
                transparent_tls: Some(3443),
                transparent_http: Some(3080),
                tcp_transparent: None,
                tcp_addresses: "198.18.0.0/16".into(),
                cloudsql: Some(3307),
            },
            ..state(&policy)
        };
        let mut request = Request::builder()
            .method("GET")
            .uri("/v1/setup")
            .header("host", "10.43.0.53:8080")
            .body(Body::empty())
            .unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from((DEV_IP, 40000))));
        let response = environment_router(state.clone())
            .oneshot(request)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let json: Value =
            serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(json["host"], "10.43.0.53");
        assert_eq!(json["api_port"], 8080);
        assert_eq!(json["forward_proxy_port"], 3128);
        assert_eq!(json["transparent_tls_port"], 3443);
        assert!(json.get("tcp_transparent_port").is_none());
        assert_eq!(json["tcp_addresses"], "198.18.0.0/16");
        assert_eq!(json["cloudsql_port"], 3307);

        let mut request = Request::builder()
            .method("GET")
            .uri("/v1/bootstrap")
            .header("host", "proxybox:8080")
            .body(Body::empty())
            .unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from((DEV_IP, 40000))));
        let response = environment_router(state).oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["content-type"], "text/x-shellscript");
        let script = String::from_utf8(
            response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(script.starts_with("#!/bin/sh\n"), "{script}");
        assert!(
            script.contains("MONDENKIND_API:-http://proxybox:8080"),
            "{script}"
        );
        assert!(script.contains("/v1/cli/linux/$arch"), "{script}");
        assert!(script.contains("mondenkind setup \"$@\""), "{script}");
    }

    /// alice's `dev` holds `notes` (tokens for `notes-mcp`, put into requests to
    /// `notes.example.org`) and may ask for more; bob's `other` holds nothing.
    fn token_state() -> (ApiState, std::sync::Arc<crate::jwt::Jwt>) {
        let text = format!(
            r#"
[permission_sets.notes]
jwt = [{{ audience = "notes-mcp", claims = {{ team = "docs", roles = ["reader"] }}, inject = {{ domain = "notes.example.org", header = "Authorization", format = "Bearer {{value}}" }} }}]

[permission_sets.notes-writer]
jwt = [{{ audience = "notes-mcp", claims = {{ roles = ["writer"] }} }}]

[permission_sets.notes-eng]
jwt = [{{ audience = "notes-mcp", claims = {{ team = "eng" }} }}]

[users.alice]
permission_sets = ["notes"]
requestable_permission_sets = ["notes-writer", "notes-eng"]

[users.bob]

[environments.dev]
owner = "user:alice"
addresses = ["{DEV_IP}/32"]

[environments.other]
owner = "user:bob"
addresses = ["10.0.0.7/32"]
"#
        );
        let definitions = crate::definitions::DefinitionsFile::parse(&text)
            .unwrap()
            .into_definitions()
            .unwrap();
        let policy = definitions.policy().unwrap();
        let policy = crate::state::shared_in_memory_with(policy, definitions);
        let key = std::env::temp_dir()
            .join(format!("mondenkind-jwt-api-{}", uuid::Uuid::new_v4()))
            .join("issuer.p8");
        let jwt = std::sync::Arc::new(crate::jwt::Jwt::new(
            std::sync::Arc::new(
                crate::oidc::Issuer::open(&key, "https://proxybox.example").unwrap(),
            ),
            SignedDuration::from_mins(10),
            Some("//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/x".to_owned()),
        ));
        (
            ApiState {
                jwt: Some(jwt.clone()),
                ..state(&policy)
            },
            jwt,
        )
    }

    /// Asks for `items` from `dev` and has alice approve them for `expires_in`.
    async fn ask_and_approve(state: &ApiState, items: Value, expires_in: &str) {
        let (status, json) = call(
            environment_router(state.clone()),
            DEV_IP,
            "POST",
            "/v1/requests",
            Some(json!({"items": items, "reason": "test"})),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{json}");
        let id = json["id"].as_str().unwrap();
        let (status, json) = call(
            admin_router(state.clone()),
            Ipv4Addr::LOCALHOST,
            "POST",
            &format!("/v1/requests/{id}/approve"),
            Some(json!({"by": "alice", "expires_in": expires_in})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
    }

    #[tokio::test]
    async fn jwt_tokens_say_who_the_environment_is_for_the_audiences_it_holds() {
        let (state, jwt) = token_state();
        let get = |peer: Ipv4Addr, path: &'static str| {
            call(environment_router(state.clone()), peer, "GET", path, None)
        };

        let (status, json) = get(DEV_IP, "/v1/jwt").await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["issuer"], "https://proxybox.example");
        assert_eq!(
            json["audiences"],
            json!([{
                "audience": "notes-mcp",
                "claims": {"roles": ["reader"], "team": "docs"},
                "sets": ["notes"],
                "inject": [{"domain": "notes.example.org", "header": "Authorization"}],
            }])
        );

        let (status, json) = get(DEV_IP, "/v1/jwt/token?audience=notes-mcp").await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["audience"], "notes-mcp");
        let claims = jwt
            .issuer()
            .verify(json["token"].as_str().unwrap(), Timestamp::now())
            .unwrap();
        assert_eq!(claims["iss"], "https://proxybox.example");
        assert_eq!(claims["aud"], "notes-mcp");
        assert_eq!(claims["sub"], "dev");
        assert_eq!(claims["environment"], "dev");
        assert_eq!(claims["owner"], "user:alice");
        assert_eq!(claims["sets"], json!(["notes"]));
        assert_eq!(claims["roles"], json!(["reader"]));
        assert_eq!(claims["team"], "docs");
        let expires_at: Timestamp = json["expires_at"].as_str().unwrap().parse().unwrap();
        assert_eq!(claims["exp"], expires_at.as_second());

        // Not for an audience it does not hold, not for GCP's, not without saying which,
        // and not for an environment that holds none; a stranger is nobody.
        for (peer, path, status, code) in [
            (
                DEV_IP,
                "/v1/jwt/token?audience=wiki",
                StatusCode::FORBIDDEN,
                "not_requestable",
            ),
            (
                DEV_IP,
                "/v1/jwt/token?audience=//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/x",
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_request",
            ),
            (
                DEV_IP,
                "/v1/jwt/token?audience=a%20b",
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_request",
            ),
            (
                DEV_IP,
                "/v1/jwt/token",
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_request",
            ),
            (
                "10.0.0.7".parse().unwrap(),
                "/v1/jwt/token?audience=notes-mcp",
                StatusCode::FORBIDDEN,
                "not_requestable",
            ),
            (
                STRANGER_IP,
                "/v1/jwt/token?audience=notes-mcp",
                StatusCode::FORBIDDEN,
                "unknown_environment",
            ),
        ] {
            let (got, json) = get(peer, path).await;
            assert_eq!(got, status, "{path}: {json}");
            assert_eq!(json["code"], code, "{path}: {json}");
        }
        let (_, json) = get("10.0.0.7".parse().unwrap(), "/v1/jwt").await;
        assert_eq!(json["audiences"], json!([]));

        // What became of each is in the environment's log, by audience.
        let log = state
            .env_log
            .entries(&EnvironmentId::new("dev").unwrap(), None);
        let noted: Vec<(String, crate::env_log::Outcome)> = log
            .iter()
            .filter(|entry| entry.what == crate::env_log::What::Jwt)
            .map(|entry| (entry.target.clone(), entry.outcome))
            .collect();
        assert!(
            noted.contains(&("notes-mcp".to_owned(), crate::env_log::Outcome::Allowed)),
            "{noted:?}"
        );
        assert!(
            noted.contains(&("wiki".to_owned(), crate::env_log::Outcome::Refused)),
            "{noted:?}"
        );
    }

    #[tokio::test]
    async fn approved_requests_add_audiences_and_claims_while_they_last() {
        let (state, jwt) = token_state();
        let token = |audience: &'static str| {
            let state = state.clone();
            async move {
                call(
                    environment_router(state),
                    DEV_IP,
                    "GET",
                    &format!("/v1/jwt/token?audience={audience}"),
                    None,
                )
                .await
            }
        };

        // An audience asked for on its own: who the environment is, and nothing a set says.
        ask_and_approve(
            &state,
            json!([{"permission": {"jwt": {"audience": "wiki"}}}]),
            "5m",
        )
        .await;
        let (status, json) = token("wiki").await;
        assert_eq!(status, StatusCode::OK, "{json}");
        let claims = jwt
            .issuer()
            .verify(json["token"].as_str().unwrap(), Timestamp::now())
            .unwrap();
        assert_eq!(claims["aud"], "wiki");
        assert_eq!(claims["owner"], "user:alice");
        assert_eq!(claims["sets"], json!([]));
        assert!(claims.get("roles").is_none());
        // The token does not outlast the approval behind it.
        let left = claims["exp"].as_i64().unwrap() - Timestamp::now().as_second();
        assert!((1..=300).contains(&left), "{left}");

        // A set asked for adds to what the tokens say.
        ask_and_approve(&state, json!([{"set": "notes-writer"}]), "30m").await;
        let (status, json) = token("notes-mcp").await;
        assert_eq!(status, StatusCode::OK, "{json}");
        let claims = jwt
            .issuer()
            .verify(json["token"].as_str().unwrap(), Timestamp::now())
            .unwrap();
        assert_eq!(claims["roles"], json!(["reader", "writer"]));
        assert_eq!(claims["sets"], json!(["notes", "notes-writer"]));

        // Sets that contradict one another: no token says both, and the status says why.
        ask_and_approve(&state, json!([{"set": "notes-eng"}]), "30m").await;
        let (status, json) = token("notes-mcp").await;
        assert_eq!(status, StatusCode::CONFLICT, "{json}");
        assert!(json["message"].as_str().unwrap().contains("team"), "{json}");
        let (_, json) = call(
            environment_router(state.clone()),
            DEV_IP,
            "GET",
            "/v1/jwt",
            None,
        )
        .await;
        let notes = json["audiences"]
            .as_array()
            .unwrap()
            .iter()
            .find(|audience| audience["audience"] == "notes-mcp")
            .unwrap();
        assert!(
            notes["problem"].as_str().unwrap().contains("team"),
            "{json}"
        );
    }

    #[tokio::test]
    async fn the_issuers_keys_are_read_without_saying_who_asks() {
        let (state, jwt) = token_state();
        for peer in [DEV_IP, STRANGER_IP] {
            let (status, json) = call(
                environment_router(state.clone()),
                peer,
                "GET",
                "/.well-known/jwks.json",
                None,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{json}");
            assert_eq!(json, jwt.issuer().jwks());
            let (status, json) = call(
                environment_router(state.clone()),
                peer,
                "GET",
                "/.well-known/openid-configuration",
                None,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{json}");
            assert_eq!(
                json["jwks_uri"],
                "https://proxybox.example/.well-known/jwks.json"
            );
        }
        // Without an issuer there is nothing to read, and no token to be had.
        let policy = policy();
        for path in [
            "/.well-known/jwks.json",
            "/v1/jwt",
            "/v1/jwt/token?audience=x",
        ] {
            let (status, _) = env(&policy, DEV_IP, "GET", path, None).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        }
    }

    #[tokio::test]
    async fn gcp_tokens_carry_the_roles_an_environment_holds_and_no_other() {
        use base64::Engine;

        let alice = Principal::User(UserId::new("alice").unwrap());
        let role_set = |id: &str, role: &str| {
            PermissionSet::new(
                PermissionSetId::new(id).unwrap(),
                vec![Permission::Gcp(
                    mondenkind_core::GcpRole::new(role).unwrap(),
                )],
            )
        };
        let mut dev = IsolatedEnvironment::new(EnvironmentId::new("dev").unwrap(), alice.clone());
        dev.addresses
            .insert(format!("{DEV_IP}/32").parse().unwrap());
        let policy = Policy::new(
            vec![
                role_set("gcp-viewer", "viewer"),
                role_set("gcp-deploy", "deploy"),
            ],
            BTreeMap::from([(
                alice,
                Attachment {
                    granted: vec![PermissionSetId::new("gcp-viewer").unwrap()],
                    requestable: vec![PermissionSetId::new("gcp-deploy").unwrap()],
                    selectable: Vec::new(),
                },
            )]),
            vec![dev],
        )
        .unwrap();
        let policy = crate::state::shared_in_memory(policy);
        let key = std::env::temp_dir()
            .join(format!("mondenkind-gcp-api-{}", uuid::Uuid::new_v4()))
            .join("issuer.p8");
        let audience =
            "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/x";
        let state = ApiState {
            gcp: Some(std::sync::Arc::new(crate::gcp::Gcp::new(
                std::sync::Arc::new(
                    crate::oidc::Issuer::open(&key, "https://proxybox.example").unwrap(),
                ),
                audience.to_owned(),
                SignedDuration::from_mins(10),
            ))),
            ..state(&policy)
        };

        let (status, json) = call(
            environment_router(state.clone()),
            DEV_IP,
            "GET",
            "/v1/gcp",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["audience"], audience);
        assert_eq!(json["roles"], json!(["viewer"]));

        let (status, json) = call(
            environment_router(state.clone()),
            DEV_IP,
            "GET",
            "/v1/gcp/token?role=viewer",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["role"], "viewer");
        let token = json["token"].as_str().unwrap();
        let payload = token.split('.').nth(1).unwrap();
        let claims: Value = serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(payload)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(claims["sub"], "dev");
        assert_eq!(claims["role"], "viewer");
        assert_eq!(claims["aud"], audience);

        // A role not held is refused, and the log says which set would grant it.
        let (status, json) = call(
            environment_router(state.clone()),
            DEV_IP,
            "GET",
            "/v1/gcp/token?role=deploy",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{json}");
        let (_, log) = call(
            environment_router(state.clone()),
            DEV_IP,
            "GET",
            "/v1/log",
            None,
        )
        .await;
        let refused = log
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["outcome"] == "refused")
            .unwrap();
        assert_eq!(refused["what"], "gcp");
        assert_eq!(refused["target"], "deploy");
        assert_eq!(refused["now"], "requestable");
        assert_eq!(refused["sets"], json!(["gcp-deploy"]));

        // Every token carries a role; asking for none is a mistake.
        let (status, _) = call(
            environment_router(state),
            DEV_IP,
            "GET",
            "/v1/gcp/token",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[tokio::test]
    async fn the_log_tells_an_environment_what_became_of_its_attempts_and_what_to_ask_for() {
        use crate::env_log::{Event, Subject, What};

        let policy = policy();
        let state = state(&policy);
        let dev = EnvironmentId::new("dev").unwrap();
        let host = |name: &str| Subject::host(DomainName::parse(name).unwrap(), Some(443));
        state.env_log.record(
            &dev,
            Event::refused(What::Connect, host("api.prod.example.net"), "not granted"),
        );
        state.env_log.record(
            &dev,
            Event::refused(What::Connect, host("api.prod.example.net"), "not granted"),
        );
        state.env_log.record(
            &dev,
            Event::refused(What::Connect, host("example.org"), "not granted"),
        );
        state.env_log.record(
            &EnvironmentId::new("other").unwrap(),
            Event::refused(What::Connect, host("elsewhere.example.org"), "not granted"),
        );

        let router = environment_router(state.clone());
        let (status, json) = call(router, DEV_IP, "GET", "/v1/log?since=1h", None).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        let entries = json.as_array().unwrap();
        assert_eq!(entries.len(), 2, "{json}");
        let by_target = |target: &str| {
            entries
                .iter()
                .find(|e| e["target"] == target)
                .unwrap_or_else(|| panic!("{target} in {json}"))
                .clone()
        };
        let prod = by_target("api.prod.example.net:443");
        assert_eq!(prod["outcome"], "refused");
        assert_eq!(prod["what"], "connect");
        assert_eq!(prod["reason"], "not granted");
        assert_eq!(prod["count"], 2);
        assert_eq!(prod["now"], "requestable");
        assert_eq!(prod["sets"], json!(["prod"]));
        let other = by_target("example.org:443");
        assert_eq!(other["now"], "ask");
        assert_eq!(other["arguments"], "--read example.org");

        // A window must be a positive duration, and no longer than durations get: the
        // time it starts at is counted back from the present.
        for since in ["0s", "soon", "-1h", "8766001h", "7304484d"] {
            let router = environment_router(state.clone());
            let (status, json) = call(
                router,
                DEV_IP,
                "GET",
                &format!("/v1/log?since={since}"),
                None,
            )
            .await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{since}: {json}");
        }
        // Somebody else's address sees nothing of dev's.
        let router = environment_router(state);
        let (status, _) = call(router, Ipv4Addr::new(192, 0, 2, 99), "GET", "/v1/log", None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    async fn call(
        router: Router,
        peer: Ipv4Addr,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder().method(method).uri(path);
        let body = match body {
            Some(json) => {
                request = request.header(header::CONTENT_TYPE, "application/json");
                Body::from(json.to_string())
            }
            None => Body::empty(),
        };
        let mut request = request.body(body).unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from((peer, 40000))));
        let response = router.oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let json = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into()))
        };
        (status, json)
    }

    async fn env(
        policy: &SharedPolicy,
        peer: Ipv4Addr,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        call(environment_router(state(policy)), peer, method, path, body).await
    }

    async fn admin(
        policy: &SharedPolicy,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        call(
            admin_router(state(policy)),
            Ipv4Addr::LOCALHOST,
            method,
            path,
            body,
        )
        .await
    }

    async fn submit(policy: &SharedPolicy, body: Value) -> String {
        let (status, json) = env(policy, DEV_IP, "POST", "/v1/requests", Some(body)).await;
        assert_eq!(status, StatusCode::CREATED, "{json}");
        json["id"].as_str().unwrap().to_owned()
    }

    #[tokio::test]
    async fn environment_describes_itself() {
        let policy = policy();
        let (status, json) = env(&policy, DEV_IP, "GET", "/v1/environment", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["id"], "dev");
        assert_eq!(json["owner"], "user:alice");
        assert_eq!(json["approvers"], json!(["alice"]));
        assert_eq!(json["granted_sets"][0]["id"], "web");
        assert_eq!(json["requestable_sets"][0]["id"], "prod");
        assert_eq!(json["requestable_sets"][0]["description"], "Production");
        assert_eq!(json["requestable_sets"][0]["max_request_duration"], "PT1H");
        // It uses nobody's resources but its owner's, and so names no groups.
        assert!(json.get("groups").is_none(), "{json}");

        let (policy, dir) = policy_with_secrets();
        let (_, json) = env(&policy, DEV_IP, "GET", "/v1/environment", None).await;
        assert_eq!(json["groups"], json!(["data", "infra"]));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn an_environment_sees_what_it_opens_and_which_environments_it_reaches() {
        use crate::access::tests::{HERMES_IP, RESEARCHER_IP, WIDE_IP, WRITER_IP, agents};

        let policy = agents(Some("group:research"));
        let seen = |peer: Ipv4Addr| {
            let policy = policy.clone();
            async move {
                let (status, json) = env(&policy, peer, "GET", "/v1/environment", None).await;
                assert_eq!(status, StatusCode::OK, "{json}");
                json
            }
        };

        // What it opens, under the name the others connect to.
        let researcher = seen(RESEARCHER_IP).await;
        assert_eq!(
            researcher["serve"],
            json!({
                "name": "researcher.env.mondenkind.internal",
                "ports": [
                    { "port": 80, "to": "10.0.1.11:8000" },
                    { "port": 443, "to": "10.0.1.11:8443" },
                    { "port": 9900, "to": "10.0.1.11:9900" },
                    { "port": 9901, "to": "10.0.1.11:8080" },
                ],
            })
        );
        assert!(researcher.get("reaches").is_none(), "{researcher}");

        // What it reaches: every environment of the owner its set says, or the one named,
        // each with the ports open to it there.
        let hermes = seen(HERMES_IP).await;
        assert_eq!(
            hermes["reaches"],
            json!([
                {
                    "environment": "librarian",
                    "owner": "group:research",
                    "name": "librarian.env.mondenkind.internal",
                    "ports": [9900],
                },
                {
                    "environment": "researcher",
                    "owner": "group:research",
                    "name": "researcher.env.mondenkind.internal",
                    "ports": [9900],
                },
            ])
        );
        assert!(hermes.get("serve").is_none(), "{hermes}");
        assert_eq!(
            seen(WRITER_IP).await["reaches"],
            json!([{
                "environment": "researcher",
                "owner": "group:research",
                "name": "researcher.env.mondenkind.internal",
                "ports": [80, 443, 9900, 9901],
            }])
        );
        // Grants for hosts, however wide, reach no environment.
        let wide = seen(WIDE_IP).await;
        assert!(wide.get("reaches").is_none(), "{wide}");
        assert!(wide.get("serve").is_none(), "{wide}");

        // The name with another owner is no longer among what is reached.
        let taken = agents(Some("group:writers"));
        let (_, json) = env(&taken, WRITER_IP, "GET", "/v1/environment", None).await;
        assert!(json.get("reaches").is_none(), "{json}");
        let (_, json) = env(&taken, HERMES_IP, "GET", "/v1/environment", None).await;
        assert_eq!(json["reaches"].as_array().unwrap().len(), 1, "{json}");
        assert_eq!(json["reaches"][0]["environment"], "librarian");
    }

    #[tokio::test]
    async fn unknown_peers_are_forbidden_everywhere() {
        let policy = policy();
        for (method, path, body) in [
            ("GET", "/v1/environment", None),
            ("GET", "/v1/requests", None),
            ("GET", "/v1/requests/x", None),
            (
                "POST",
                "/v1/requests",
                Some(json!({"items": [{"set": "prod"}], "reason": ""})),
            ),
        ] {
            let (status, json) = env(&policy, STRANGER_IP, method, path, body).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path}");
            assert_eq!(json["code"], "unknown_environment");
        }
    }

    #[tokio::test]
    async fn submitted_requests_are_pending_and_visible_to_their_environment_only() {
        let policy = policy();
        let id = submit(
            &policy,
            json!({
                "items": [{"set": "prod"}, {"permission": {"domain": "api.github.com"}}],
                "reason": "deploy",
                "requested_for": "45m",
            }),
        )
        .await;

        let (status, json) = env(&policy, DEV_IP, "GET", &format!("/v1/requests/{id}"), None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["state"], "pending");
        assert_eq!(json["environment"], "dev");
        assert_eq!(
            json["items"],
            json!([{"set": "prod"}, {"permission": {"domain": "api.github.com"}}])
        );
        assert_eq!(json["requested_for"], "PT45M");
        // prod allows 1h, the ad-hoc domain 30m: the shortest wins.
        assert_eq!(json["max_duration"], "PT30M");

        let (status, json) = env(&policy, DEV_IP, "GET", "/v1/requests", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json.as_array().unwrap().len(), 1);

        // bob's environment cannot see it.
        let (status, json) = env(
            &policy,
            "10.0.0.7".parse().unwrap(),
            "GET",
            &format!("/v1/requests/{id}"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(json["code"], "unknown_request");
        let (_, json) = env(
            &policy,
            "10.0.0.7".parse().unwrap(),
            "GET",
            "/v1/requests",
            None,
        )
        .await;
        assert_eq!(json, json!([]));
    }

    #[tokio::test]
    async fn invalid_submissions_are_rejected_with_a_reason() {
        let policy = policy();
        for (body, code) in [
            (json!({"items": [], "reason": ""}), "invalid_request"),
            (
                json!({"items": [{"set": "Prod"}], "reason": ""}),
                "invalid_request",
            ),
            (
                json!({"items": [{"permission": {"domain": "regex:("}}], "reason": ""}),
                "invalid_request",
            ),
            (
                json!({"items": [{"set": "prod"}], "reason": "", "requested_for": "1mo"}),
                "invalid_request",
            ),
            (
                json!({"items": [{"set": "prod"}], "reason": "", "requested_for": "0s"}),
                "invalid_request",
            ),
            // Longer than durations get: an hour more than a thousand years, and a second
            // more than a span holds, which used to be kept and then could not be shown.
            (
                json!({"items": [{"set": "prod"}], "reason": "", "requested_for": "8766001h"}),
                "invalid_request",
            ),
            (
                json!({"items": [{"set": "prod"}], "reason": "", "requested_for": "175307616h 1s"}),
                "invalid_request",
            ),
            (
                json!({"items": [{"set": "web"}], "reason": ""}),
                "not_requestable",
            ),
            // Other environments are reached through sets, never by a request of one's own:
            // whoever approves answers for the environment that asks, not for the other.
            (
                json!({"items": [{"permission": {"environment": {"owner": "user:bob", "ports": ["9900"]}}}], "reason": ""}),
                "not_requestable",
            ),
            (
                json!({"items": [{"permission": {"environment": {"owner": "bob", "ports": ["9900"]}}}], "reason": ""}),
                "invalid_request",
            ),
            // A role at the bastion comes with a set too: an approver answers for the
            // environment, and does not thereby say which roles it may hold there.
            (
                json!({"items": [{"permission": {"warpgate": {"role": "prod-db"}}}], "reason": ""}),
                "not_requestable",
            ),
            (
                json!({"items": [{"permission": {"warpgate": {"role": " prod-db"}}}], "reason": ""}),
                "invalid_request",
            ),
        ] {
            let (status, json) =
                env(&policy, DEV_IP, "POST", "/v1/requests", Some(body.clone())).await;
            assert!(status.is_client_error(), "{body}: {status}");
            assert_eq!(json["code"], code, "{body}: {json}");
            assert!(!json["message"].as_str().unwrap().is_empty());
        }
        let (_, json) = env(&policy, DEV_IP, "GET", "/v1/requests", None).await;
        assert_eq!(json, json!([]));
    }

    #[tokio::test]
    async fn a_request_the_approval_channel_does_not_show_whole_is_not_taken() {
        use crate::notify::RequestEvent;
        use crate::notify::tests::FakeChannel;

        let policy = policy();
        let (notifications, mut events) = crate::notify::channel();
        // A channel that shows a reason of at most 20 bytes whole.
        let with_channel = || ApiState {
            notifications: notifications.clone(),
            approval_channel: Some(std::sync::Arc::new(FakeChannel {
                room: Some(20),
                ..Default::default()
            })),
            ..state(&policy)
        };
        let ask = |reason: &str, set: &str| json!({"items": [{"set": set}], "reason": reason});
        let long = "a".repeat(21);

        // A byte too long: refused in the channel's words, under its name. Nothing is
        // recorded, and nobody is told of a request.
        let (status, json) = call(
            environment_router(with_channel()),
            DEV_IP,
            "POST",
            "/v1/requests",
            Some(ask(&long, "prod")),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{json}");
        assert_eq!(json["code"], "invalid_request");
        assert_eq!(
            json["message"],
            "the request is too long to be shown to its approvers over fake: the reason takes \
             21 bytes, and at most 20 fit"
        );
        let (_, json) = env(&policy, DEV_IP, "GET", "/v1/requests", None).await;
        assert_eq!(json, json!([]));
        assert_eq!(read(&policy).requests().count(), 0);
        assert!(events.try_recv().is_err());

        // What the policy refuses is refused for the policy's reason, however long it is.
        let (status, json) = call(
            environment_router(with_channel()),
            DEV_IP,
            "POST",
            "/v1/requests",
            Some(ask(&long, "web")),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{json}");
        assert_eq!(json["code"], "not_requestable");

        // A request that fits is taken, and its approvers are told.
        let (status, json) = call(
            environment_router(with_channel()),
            DEV_IP,
            "POST",
            "/v1/requests",
            Some(ask(&long[..20], "prod")),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{json}");
        assert_eq!(
            events.try_recv().unwrap(),
            RequestEvent::Submitted(RequestId::new(json["id"].as_str().unwrap()).unwrap())
        );
        assert!(events.try_recv().is_err());

        // Where there is no channel, there is none whose room a request is held to.
        let (status, json) = env(
            &policy,
            DEV_IP,
            "POST",
            "/v1/requests",
            Some(ask(&long, "prod")),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{json}");
        assert_eq!(read(&policy).requests().count(), 2);
    }

    #[tokio::test]
    async fn a_request_kept_from_before_durations_had_a_limit_is_still_shown() {
        let policy = policy();
        // As a store may hold one: asked for a second longer than a span holds, which no
        // request made now is. Showing it used to end whatever task did.
        let old = mondenkind_core::PermissionRequest::new(
            RequestId::new("old").unwrap(),
            EnvironmentId::new("dev").unwrap(),
            vec![mondenkind_core::RequestedItem::Set(
                PermissionSetId::new("prod").unwrap(),
            )],
            "deploy",
            Some(SignedDuration::from_secs(631_107_417_601)),
            Timestamp::now(),
        )
        .unwrap();
        write(&policy).submit_request(old).unwrap();

        for (status, json) in [
            env(&policy, DEV_IP, "GET", "/v1/requests", None).await,
            env(&policy, DEV_IP, "GET", "/v1/requests/old", None).await,
            admin(&policy, "GET", "/v1/requests?state=pending", None).await,
        ] {
            assert_eq!(status, StatusCode::OK, "{json}");
            let shown = if json.is_array() { &json[0] } else { &json };
            assert_eq!(shown["id"], "old", "{json}");
            // The longest span there is: less than was asked, and no more can be written.
            assert_eq!(shown["requested_for"], "PT175307616H", "{json}");
        }
        // Approving it for what is shown is refused as any expiry that long is.
        let (status, json) = admin(
            &policy,
            "POST",
            "/v1/requests/old/approve",
            Some(json!({"by": "alice", "expires_in": "PT175307616H"})),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{json}");
        assert_eq!(json["code"], "invalid_request");
        let (_, json) = env(&policy, DEV_IP, "GET", "/v1/requests/old", None).await;
        assert_eq!(json["state"], "pending");
    }

    #[tokio::test]
    async fn the_sets_variables_and_git_configuration_are_served() {
        let (policy, _dir) = policy_with_secrets();
        let (status, json) = env(&policy, DEV_IP, "GET", "/v1/env", None).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(
            json,
            json!([
                { "name": "VAULT_ADDR", "value": "https://vault.example.com", "from": "set:vault" },
                { "name": "VAULT_TOKEN", "secret": "user:alice/token", "from": "set:vault" },
            ])
        );
        let (status, json) = env(&policy, DEV_IP, "GET", "/v1/gitconfig", None).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(
            json,
            json!([{ "key": "url.https://github.com/.insteadOf", "value": "git@github.com:", "from": "set:vault" }])
        );
        // Apart, for `mondenkind secret exec`; never among the ones above.
        let (status, json) = env(&policy, DEV_IP, "GET", "/v1/exec-env", None).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(
            json,
            json!([
                { "name": "VAULT_NAMESPACE", "value": "admin", "from": "set:vault" },
                { "name": "VAULT_ROOT_TOKEN", "secret": "user:alice/token", "from": "set:vault" },
            ])
        );
        // A stranger gets nothing.
        for path in ["/v1/env", "/v1/exec-env"] {
            let (status, _) = env(&policy, STRANGER_IP, "GET", path, None).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
        }
    }

    #[test]
    fn a_persons_token_decides_as_them_and_the_operators_as_it_says() {
        let alice = UserId::new("alice").unwrap();
        let person = AdminCaller::Person(alice.clone());
        assert_eq!(
            admin_decider(Some(&person), None).unwrap(),
            (alice.clone(), Via::AdminApi)
        );
        assert_eq!(
            admin_decider(Some(&person), Some("alice")).unwrap(),
            (alice.clone(), Via::AdminApi)
        );
        let refused = admin_decider(Some(&person), Some("bob")).unwrap_err();
        assert_eq!(refused.status, StatusCode::FORBIDDEN);
        assert!(
            refused.body.message.contains("alice's"),
            "{}",
            refused.body.message
        );
        // The operator's token names whom it decides as, and the trail says it was claimed.
        for caller in [Some(&AdminCaller::Operator), None] {
            assert_eq!(
                admin_decider(caller, Some("bob")).unwrap(),
                (UserId::new("bob").unwrap(), Via::AdminOperator)
            );
            assert_eq!(
                admin_decider(caller, None).unwrap_err().status,
                StatusCode::UNPROCESSABLE_ENTITY
            );
        }
    }

    #[tokio::test]
    async fn the_variables_carry_a_tag_that_follows_them_and_the_secrets_in_files() {
        let (policy, dir) = policy_with_secrets();
        let ask = |tag: Option<String>| {
            let policy = policy.clone();
            async move {
                let mut request = Request::builder().uri("/v1/env");
                if let Some(tag) = tag {
                    request = request.header(header::IF_NONE_MATCH, tag);
                }
                let mut request = request.body(Body::empty()).unwrap();
                request
                    .extensions_mut()
                    .insert(ConnectInfo(SocketAddr::from((DEV_IP, 40000))));
                let response = environment_router(state(&policy))
                    .oneshot(request)
                    .await
                    .unwrap();
                let tag = response
                    .headers()
                    .get(header::ETAG)
                    .map(|v| v.to_str().unwrap().to_owned());
                (response.status(), tag)
            }
        };
        let (status, tag) = ask(None).await;
        assert_eq!(status, StatusCode::OK);
        let tag = tag.expect("an ETag");
        assert!(tag.starts_with('"') && tag.ends_with('"'), "{tag}");
        assert!(!tag.contains("ghp_secret"));
        // The same answer: not modified, with the tag again.
        let (status, again) = ask(Some(tag.clone())).await;
        assert_eq!(status, StatusCode::NOT_MODIFIED);
        assert_eq!(again.as_deref(), Some(tag.as_str()));
        let (status, _) = ask(Some(format!("\"other\", {tag}"))).await;
        assert_eq!(status, StatusCode::NOT_MODIFIED);
        // A secret's file rewritten: a new tag, though the variables read the same.
        std::fs::write(dir.join("token"), "ghp_rotated\n").unwrap();
        let (status, rotated) = ask(Some(tag.clone())).await;
        assert_eq!(status, StatusCode::OK);
        assert_ne!(rotated.as_deref(), Some(tag.as_str()));
    }

    /// What `GET /v1/env` answered the development environment, and how long it took.
    struct EnvAsked {
        status: StatusCode,
        tag: Option<String>,
        /// `Preference-Applied`.
        applied: Option<String>,
        /// `Mondenkind-Generation`.
        generation: Option<String>,
        took: std::time::Duration,
    }

    /// Asks `GET /v1/env` as the development environment, with the tag, the preference and
    /// the generation given.
    async fn ask_env(
        policy: &SharedPolicy,
        tag: Option<String>,
        prefer: Option<&str>,
        generation: Option<String>,
    ) -> EnvAsked {
        let mut request = Request::builder().uri("/v1/env");
        if let Some(tag) = tag {
            request = request.header(header::IF_NONE_MATCH, tag);
        }
        if let Some(prefer) = prefer {
            request = request.header("prefer", prefer);
        }
        if let Some(generation) = generation {
            request = request.header("mondenkind-generation", generation);
        }
        let mut request = request.body(Body::empty()).unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from((DEV_IP, 40000))));
        let started = tokio::time::Instant::now();
        let response = environment_router(state(policy))
            .oneshot(request)
            .await
            .unwrap();
        let header = |name: &str| {
            response
                .headers()
                .get(name)
                .map(|v| v.to_str().unwrap().to_owned())
        };
        EnvAsked {
            status: response.status(),
            tag: header("etag"),
            applied: header("preference-applied"),
            generation: header("mondenkind-generation"),
            took: started.elapsed(),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn what_was_told_since_the_generation_asked_with_is_not_waited_for() {
        use std::time::Duration;

        let (policy, _dir) = policy_with_secrets();
        let first = ask_env(&policy, None, None, None).await;
        let tag = first.tag.expect("an ETag");
        let seen = first.generation.expect("a generation");
        // Nothing told since the caller looked at everything: held, as without a generation.
        let held = ask_env(
            &policy,
            Some(tag.clone()),
            Some("wait=30"),
            Some(seen.clone()),
        )
        .await;
        assert_eq!(held.status, StatusCode::NOT_MODIFIED);
        assert_eq!(held.took, Duration::from_secs(30));
        assert_eq!(held.generation.as_deref(), Some(seen.as_str()));

        // Between two questions, while nobody waits, the sets change git's configuration
        // alone: the variables and their tag stay as they were.
        let mut changed = read(&policy).definitions().clone();
        let vault = changed
            .permission_sets
            .iter_mut()
            .find(|set| set.id.as_str() == "vault")
            .unwrap();
        vault.gitconfig.insert(
            "url.https://git.example.com/.insteadOf".into(),
            "git@git.example.com:".into(),
        );
        write(&policy)
            .replace_definitions(changed, Via::AdminApi, None)
            .unwrap();
        // The caller that looked at everything before is answered at once, and told the
        // generation now, though the variables are not modified.
        let told = ask_env(
            &policy,
            Some(tag.clone()),
            Some("wait=30"),
            Some(seen.clone()),
        )
        .await;
        assert_eq!(told.status, StatusCode::NOT_MODIFIED);
        assert_eq!(told.tag.as_deref(), Some(tag.as_str()));
        assert_eq!(told.took, Duration::ZERO);
        let now = told.generation.expect("a generation");
        assert_ne!(now, seen);
        // With that one, it is held again; and a generation that cannot be read is none.
        for generation in [now, "soon".to_owned()] {
            let held = ask_env(
                &policy,
                Some(tag.clone()),
                Some("wait=30"),
                Some(generation),
            )
            .await;
            assert_eq!(held.status, StatusCode::NOT_MODIFIED);
            assert_eq!(held.took, Duration::from_secs(30));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_variables_wait_for_a_change_when_asked_to() {
        use std::time::Duration;

        let (policy, _dir) = policy_with_secrets();
        // The answer's status, its tag, the wait it says it applied, and how long it took.
        let ask = |tag: Option<String>, prefer: Option<&'static str>| {
            let policy = policy.clone();
            async move {
                let asked = ask_env(&policy, tag, prefer, None).await;
                (asked.status, asked.tag, asked.applied, asked.took)
            }
        };
        let (status, tag, applied, took) = ask(None, None).await;
        assert_eq!(
            (status, applied, took),
            (StatusCode::OK, None, Duration::ZERO)
        );
        let tag = tag.expect("an ETag");

        // Nothing changes: not modified, once the wait is over.
        let (status, again, applied, took) = ask(Some(tag.clone()), Some("wait=30")).await;
        assert_eq!(status, StatusCode::NOT_MODIFIED);
        assert_eq!(again.as_deref(), Some(tag.as_str()));
        assert_eq!(applied.as_deref(), Some("wait=30"));
        assert_eq!(took, Duration::from_secs(30));
        // Among other preferences, and no longer than ProxyBox waits at most.
        let (_, _, applied, took) = ask(Some(tag.clone()), Some("respond-async, wait=5")).await;
        assert_eq!(
            (applied.as_deref(), took),
            (Some("wait=5"), Duration::from_secs(5))
        );
        let (_, _, applied, took) = ask(Some(tag.clone()), Some("wait=100000")).await;
        assert_eq!((applied.as_deref(), took), (Some("wait=300"), ENV_MAX_WAIT));
        // No wait asked, none at all, or none that can be read: the answer at once.
        for prefer in [
            None,
            Some("wait=0"),
            Some("wait=soon"),
            Some("respond-async"),
        ] {
            let (status, _, applied, took) = ask(Some(tag.clone()), prefer).await;
            assert_eq!(
                (status, applied, took),
                (StatusCode::NOT_MODIFIED, None, Duration::ZERO),
                "{prefer:?}"
            );
        }
        // Variables that differ from the tag asked with are no reason to wait.
        let (status, _, applied, took) = ask(Some("\"old\"".to_owned()), Some("wait=30")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            (applied.as_deref(), took),
            (Some("wait=30"), Duration::ZERO)
        );

        // The definitions applied again, as they were, while it waits: the answer comes then,
        // not modified, so that the rest is looked at again.
        let waiting = tokio::spawn(ask(Some(tag.clone()), Some("wait=30")));
        tokio::time::sleep(Duration::from_secs(5)).await;
        let definitions = read(&policy).definitions().clone();
        write(&policy)
            .replace_definitions(definitions.clone(), Via::AdminApi, None)
            .unwrap();
        let (status, again, _, took) = waiting.await.unwrap();
        assert_eq!(status, StatusCode::NOT_MODIFIED);
        assert_eq!(again.as_deref(), Some(tag.as_str()));
        assert_eq!(took, Duration::from_secs(5));
        // Definitions that give the environment other variables: the new ones, at once.
        let waiting = tokio::spawn(ask(Some(tag.clone()), Some("wait=30")));
        tokio::time::sleep(Duration::from_secs(5)).await;
        let mut changed = definitions;
        let vault = changed
            .permission_sets
            .iter_mut()
            .find(|set| set.id.as_str() == "vault")
            .unwrap();
        vault.env.insert(
            "VAULT_ADDR".into(),
            mondenkind_core::EnvValue::Literal("https://vault2.example.com".into()),
        );
        write(&policy)
            .replace_definitions(changed, Via::AdminApi, None)
            .unwrap();
        let (status, new, _, took) = waiting.await.unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_ne!(new.as_deref(), Some(tag.as_str()));
        assert_eq!(took, Duration::from_secs(5));
    }

    #[test]
    fn the_tag_changes_when_a_secret_stops_being_handed_out() {
        let tag_of = |readable: bool| {
            let (policy, dir) = policy_with_secrets_where(readable);
            let policy = read(&policy);
            let environment = policy.identify(DEV_IP.into()).unwrap();
            let variables = declared_env(&policy, environment);
            assert!(
                variables.iter().any(|v| v.secret.is_some()),
                "{variables:?}"
            );
            let tag = env_tag(&policy, &variables);
            std::fs::remove_dir_all(dir).unwrap();
            (tag, variables)
        };
        let (readable, variables) = tag_of(true);
        let (concealed, same_variables) = tag_of(false);
        // The variables and the value are the same; what is watched must still be read
        // again, to find the value gone.
        assert_eq!(variables, same_variables);
        assert_eq!(readable, tag_of(true).0);
        assert_ne!(readable, concealed);
    }

    #[tokio::test]
    async fn pagerduty_apps_and_sign_ins_are_never_handed_to_environments() {
        crate::secrets::test_vault();
        let file =
            std::env::temp_dir().join(format!("mondenkind-api-pagerduty-{}", uuid::Uuid::new_v4()));
        std::fs::write(&file, "pdcs-client-secret\n").unwrap();
        let definitions = crate::definitions::DefinitionsFile::parse(&format!(
            "[permission_sets.pd]\nsecrets = [\"pd-app\", \"pagerduty\"]\n\
             inject = [{{ secret = \"pd-app\", domain = \"api.pagerduty.com\", header = \"X-App\" }}, \
             {{ secret = \"pagerduty\", domain = \"api.pagerduty.com\", header = \"Authorization\" }}]\n\
             [users.alice]\npermission_sets = [\"pd\"]\n\
             [users.alice.secrets.pd-app]\nkind = \"pagerduty-app\"\nfile = \"{}\"\n\
             client_id = \"c1\"\nsubdomain = \"acme\"\nscopes = [\"incidents.read\"]\n\
             [environments.dev]\nowner = \"user:alice\"\naddresses = [\"10.0.0.5/32\"]\n",
            file.display()
        ))
        .unwrap()
        .into_definitions()
        .unwrap();
        let policy =
            crate::state::shared_in_memory_with(definitions.policy().unwrap(), definitions);
        let user = mondenkind_store::SecretKind::from_parts(
            "pagerduty-user",
            r#"{"app":"user:alice/pd-app","client_id":"c1","subdomain":"acme","region":"us","account_id":"P1","user_id":"P2","sub":"alice@example.com"}"#,
        )
        .unwrap();
        let secret: mondenkind_core::SecretRef = "user:alice/pagerduty".parse().unwrap();
        let (nonce, sealed) = crate::secrets::test_vault().seal(&secret, "pd-refresh");
        crate::state::write(&policy)
            .put_owned_secret(mondenkind_store::OwnedSecret {
                owner: secret.owner.clone(),
                name: secret.name.clone(),
                spec: mondenkind_store::SecretSpec {
                    kind: user,
                    source: mondenkind_store::SecretSource::Stored { nonce, sealed },
                    description: String::new(),
                    readable: false,
                },
                updated_at: Timestamp::now(),
                updated_by: UserId::new("alice").unwrap(),
            })
            .unwrap();
        // Granted and listed, as what is put into requests; never read, as `mondenkind secret
        // get` and `exec` would.
        let (status, json) = env(&policy, DEV_IP, "GET", "/v1/secrets", None).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        let kinds: Vec<&str> = json
            .as_array()
            .unwrap()
            .iter()
            .map(|granted| granted["kind"].as_str().unwrap())
            .collect();
        assert_eq!(kinds, ["pagerduty-app", "pagerduty-user"]);
        for name in ["pd-app", "pagerduty"] {
            let (status, json) =
                env(&policy, DEV_IP, "GET", &format!("/v1/secrets/{name}"), None).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{name}: {json}");
            assert_eq!(json["code"], "secret_not_readable");
            assert!(!json.to_string().contains("pd-refresh"), "{json}");
            assert!(!json.to_string().contains("pdcs-client-secret"), "{json}");
        }
        std::fs::remove_file(file).unwrap();
    }

    #[tokio::test]
    async fn an_ssh_login_is_signed_only_as_the_sets_say_and_the_key_stays() {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;
        use ring::signature::{Ed25519KeyPair, KeyPair as _};

        // The server, with a host key of its own.
        let random = ring::rand::SystemRandom::new();
        let document = Ed25519KeyPair::generate_pkcs8(&random).unwrap();
        let server = Ed25519KeyPair::from_pkcs8(document.as_ref()).unwrap();
        let host_key = crate::ssh::public_blob(server.public_key().as_ref());
        let definitions = crate::definitions::DefinitionsFile::parse(&format!(
            "[permission_sets.bastion]\nsecrets = [\"bastion\"]\n\
             ssh = [{{ secret = \"bastion\", host = \"bastion.example.com\", port = 2222, \
             host_keys = [\"ssh-ed25519 {}\"], users = [\"alice:*\"] }}]\n\
             [users.alice]\npermission_sets = [\"bastion\"]\n\
             [environments.dev]\nowner = \"user:alice\"\naddresses = [\"10.0.0.5/32\"]\n\
             [environments.other]\nowner = \"user:bob\"\naddresses = [\"10.0.0.9/32\"]\n\
             [users.bob]\n",
            STANDARD.encode(&host_key)
        ))
        .unwrap()
        .into_definitions()
        .unwrap();
        let policy =
            crate::state::shared_in_memory_with(definitions.policy().unwrap(), definitions);
        // Before the key is made, the environment sees what waits for it.
        let (status, json) = env(&policy, DEV_IP, "GET", "/v1/ssh", None).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json[0]["secret"], "user:alice/bastion");
        assert!(json[0].get("public_key").is_none(), "{json}");
        assert_eq!(json[0]["targets"][0]["host"], "bastion.example.com");
        // Alice's key, made by ProxyBox.
        let secret: mondenkind_core::SecretRef = "user:alice/bastion".parse().unwrap();
        let made = crate::ssh::generate(&secret.to_string()).unwrap();
        let (nonce, sealed) = crate::secrets::test_vault().seal(&secret, &made.value);
        crate::state::write(&policy)
            .put_owned_secret(mondenkind_store::OwnedSecret {
                owner: secret.owner.clone(),
                name: secret.name.clone(),
                spec: mondenkind_store::SecretSpec {
                    kind: mondenkind_store::SecretKind::SshKey(
                        mondenkind_store::SshKey::new(&made.public_key).unwrap(),
                    ),
                    source: mondenkind_store::SecretSource::Stored { nonce, sealed },
                    description: String::new(),
                    readable: false,
                },
                updated_at: Timestamp::now(),
                updated_by: UserId::new("alice").unwrap(),
            })
            .unwrap();
        let key = crate::ssh::blob_of_line(&made.public_key).unwrap();

        // The environment sees the key's public half and where it logs in.
        let (status, json) = env(&policy, DEV_IP, "GET", "/v1/ssh", None).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json[0]["secret"], "user:alice/bastion");
        assert_eq!(json[0]["public_key"], made.public_key);
        assert_eq!(json[0]["targets"][0]["host"], "bastion.example.com");
        assert_eq!(json[0]["targets"][0]["port"], 2222);
        assert_eq!(json[0]["targets"][0]["users"], json!(["alice:*"]));
        assert_eq!(json[0]["targets"][0]["source"], "set:bastion");
        assert!(!json.to_string().contains(&made.value));
        let (_, json) = env(&policy, Ipv4Addr::new(10, 0, 0, 9), "GET", "/v1/ssh", None).await;
        assert_eq!(json, json!([]));

        // A login, as a client asks its agent to sign it, with the server's proof.
        let session = [7u8; 32];
        let string = |out: &mut Vec<u8>, bytes: &[u8]| crate::ssh::put_string(out, bytes);
        let login = |user: &str| {
            let mut data = Vec::new();
            string(&mut data, &session);
            data.push(50);
            string(&mut data, user.as_bytes());
            string(&mut data, b"ssh-connection");
            string(&mut data, b"publickey");
            data.push(1);
            string(&mut data, b"ssh-ed25519");
            string(&mut data, &key);
            data
        };
        let mut proof = Vec::new();
        string(&mut proof, b"ssh-ed25519");
        string(&mut proof, server.sign(&session).as_ref());
        let body = |data: &[u8], bound: bool| {
            let mut body = json!({ "key": STANDARD.encode(&key), "data": STANDARD.encode(data) });
            if bound {
                body["binding"] = json!({
                    "host_key": STANDARD.encode(&host_key),
                    "signature": STANDARD.encode(&proof),
                });
            }
            body
        };
        let sign = |peer: Ipv4Addr, body: Value| {
            let policy = policy.clone();
            async move { env(&policy, peer, "POST", "/v1/ssh/sign", Some(body)).await }
        };

        let data = login("alice:db-1");
        let (status, json) = sign(DEV_IP, body(&data, true)).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        let signature = STANDARD
            .decode(json["signature"].as_str().unwrap())
            .unwrap();
        assert!(crate::ssh::host_signed(&key, &data, &signature));

        // Not under another name, not without the server's proof, not anything but a
        // login, and not for an environment that does not hold the set.
        let (status, json) = sign(DEV_IP, body(&login("root"), true)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{json}");
        assert_eq!(json["code"], "ssh_refused");
        assert!(
            json["message"].as_str().unwrap().contains("alice:*"),
            "{json}"
        );
        let (status, json) = sign(DEV_IP, body(&data, false)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{json}");
        assert!(
            json["message"].as_str().unwrap().contains("any_client"),
            "{json}"
        );
        let (status, json) = sign(DEV_IP, body(b"pay alice one million", true)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{json}");
        let (status, json) = sign(Ipv4Addr::new(10, 0, 0, 9), body(&data, true)).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{json}");
        // Nor when the agent says it was asked through a forwarded connection.
        let mut forwarded = body(&data, true);
        forwarded["forwarded"] = json!(true);
        let (status, json) = sign(DEV_IP, forwarded).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{json}");
        assert!(
            json["message"].as_str().unwrap().contains("forwarded"),
            "{json}"
        );
        // And the value is still not handed out.
        let (status, _) = env(&policy, DEV_IP, "GET", "/v1/secrets/bastion", None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn the_key_for_warpgate_is_listed_while_it_is_one_to_log_in_with_and_signs_its_users_logins()
     {
        use crate::ssh::tests::{SESSION, Server, login_data};
        use crate::warpgate_login::{Bastion, Logins};
        use crate::warpgate_names::UserPrefix;
        use crate::warpgate_sync::Keys;
        use crate::warpgate_sync::tests::holding;
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;

        const ALICES: &str = "mk.user.alice.dev";
        const BOBS: &str = "mk.user.bob.other";
        const OTHER_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 9);
        let (warpgate, elsewhere) = (Server::new(), Server::new());
        // bob's `other` holds a role at Warpgate by a set. alice's `dev` may ask for that
        // set and for one more, and holds a set that names a secret's key, which alice has
        // not made.
        let definitions = crate::definitions::DefinitionsFile::parse(&format!(
            "[permission_sets.hosts]\nwarpgate = [\"staging\"]\n\
             [permission_sets.db]\nwarpgate = [\"db-admins\"]\n\
             [permission_sets.bastion]\nsecrets = [\"bastion\"]\n\
             ssh = [{{ secret = \"bastion\", host = \"bastion.example.com\", port = 22, \
             host_keys = [\"{}\"], users = [\"alice\"] }}]\n\
             [users.alice]\npermission_sets = [\"bastion\"]\n\
             requestable_permission_sets = [\"hosts\", \"db\"]\n\
             [users.bob]\npermission_sets = [\"hosts\"]\n\
             [environments.dev]\nowner = \"user:alice\"\naddresses = [\"10.0.0.5/32\"]\n\
             [environments.other]\nowner = \"user:bob\"\naddresses = [\"10.0.0.9/32\"]\n",
            elsewhere.line()
        ))
        .unwrap()
        .into_definitions()
        .unwrap();
        let policy =
            crate::state::shared_in_memory_with(definitions.policy().unwrap(), definitions);
        let keys = Keys::default();
        let bastion =
            Bastion::new("warpgate.example.com", 2222, &[warpgate.line()], false).unwrap();
        let logins = Logins::new(bastion, UserPrefix::default(), keys.clone());
        let state = ApiState {
            warpgate: Some(std::sync::Arc::new(logins)),
            ..state(&policy)
        };
        // What is noted for the environments is counted on the audit trail, as when
        // ProxyBox runs.
        state.env_log.count_on(read(&policy).audit().clone());
        let listed = |peer: Ipv4Addr| {
            let router = environment_router(state.clone());
            async move {
                let (status, json) = call(router, peer, "GET", "/v1/ssh", None).await;
                assert_eq!(status, StatusCode::OK, "{json}");
                json
            }
        };
        // What an environment's log has of logins at the bastion: those that were signed,
        // and those that were not.
        let logged = |peer: Ipv4Addr| {
            let router = environment_router(state.clone());
            async move {
                let (status, json) = call(router, peer, "GET", "/v1/log", None).await;
                assert_eq!(status, StatusCode::OK, "{json}");
                let of = |outcome: &str| {
                    let entries = json.as_array().unwrap().iter();
                    let mut found = entries
                        .filter(|entry| entry["what"] == "ssh" && entry["outcome"] == outcome);
                    let entry = found.next().cloned();
                    assert!(found.next().is_none(), "{json}");
                    entry
                };
                (of("allowed"), of("refused"))
            }
        };
        // The roles the policy gives an environment at this moment, each with its end.
        let given = |environment: &str| {
            let policy = read(&policy);
            let id = EnvironmentId::new(environment).unwrap();
            policy.warpgate_roles(policy.environment(&id).unwrap(), Timestamp::now())
        };
        // What Warpgate is listed as for the key of `user`, good until `until`.
        let at_warpgate = |user: &str, line: &str, until: Option<Timestamp>| {
            let mut target = json!({
                "host": "warpgate.example.com",
                "port": 2222,
                "host_keys": [warpgate.line()],
                "users": [format!("{user}:*")],
                "source": "warpgate",
            });
            // When the last role ends at Warpgate, which keeps an end to the second.
            if let Some(until) = until {
                target["expires_at"] = json!(mondenkind_warpgate::to_the_second(until));
            }
            json!({
                "secret": format!("warpgate:{user}"),
                "public_key": line,
                "targets": [target],
            })
        };

        // No round has come to bob's user yet: ProxyBox holds no key for it, and none is
        // listed. Held and good for nothing, it is not listed either.
        assert_eq!(listed(OTHER_IP).await, json!([]));
        let bobs = holding(&keys, BOBS, None);
        assert_eq!(listed(OTHER_IP).await, json!([]));
        // Kept with what the set gives, for good: listed, as a key that logs in at
        // Warpgate under the user's name.
        holding(&keys, BOBS, Some(&given("other")));
        assert_eq!(
            listed(OTHER_IP).await,
            json!([at_warpgate(BOBS, &bobs, None)])
        );

        // alice's `dev` holds nothing at Warpgate, and has the secret's key alone.
        let json = listed(DEV_IP).await;
        assert_eq!(json.as_array().unwrap().len(), 1, "{json}");
        assert_eq!(json[0]["secret"], "user:alice/bastion");
        // Given the role for an hour, on alice's word, and its user kept with that: its
        // own key, before the secret's, and good until the role runs out.
        ask_and_approve(&state, json!([{"set": "hosts"}]), "1h").await;
        let for_an_hour = given("dev");
        let until = for_an_hour.values().next().copied().unwrap();
        assert!(until.is_some(), "{for_an_hour:?}");
        assert_eq!(listed(DEV_IP).await.as_array().unwrap().len(), 1);
        let alices = holding(&keys, ALICES, Some(&for_an_hour));
        let json = listed(DEV_IP).await;
        assert_eq!(json.as_array().unwrap().len(), 2, "{json}");
        assert_eq!(json[0], at_warpgate(ALICES, &alices, until));
        assert_eq!(json[1]["secret"], "user:alice/bastion");
        // Each environment has its own and not the other's.
        assert_eq!(
            listed(OTHER_IP).await,
            json!([at_warpgate(BOBS, &bobs, None)])
        );
        // Without `[warpgate]` there is nothing to log in at.
        let (_, json) = env(&policy, OTHER_IP, "GET", "/v1/ssh", None).await;
        assert_eq!(json, json!([]));

        // A login of alice's `dev` at Warpgate, as a client asks its agent to sign it,
        // with Warpgate's proof.
        let key = crate::ssh::blob_of_line(&alices).unwrap();
        let body = |key: &[u8], name: &str, server: Option<&Server>| {
            let data = login_data(name, key, None);
            let mut body = json!({ "key": STANDARD.encode(key), "data": STANDARD.encode(&data) });
            if let Some(server) = server {
                let proof = server.binding(SESSION);
                body["binding"] = json!({
                    "host_key": STANDARD.encode(&proof.host_key),
                    "signature": STANDARD.encode(&proof.signature),
                });
            }
            (data, body)
        };
        let sign = |peer: Ipv4Addr, body: Value| {
            let router = environment_router(state.clone());
            async move { call(router, peer, "POST", "/v1/ssh/sign", Some(body)).await }
        };
        let (data, asked) = body(&key, "mk.user.alice.dev:db-1", Some(&warpgate));
        let (status, json) = sign(DEV_IP, asked.clone()).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        let signature = STANDARD
            .decode(json["signature"].as_str().unwrap())
            .unwrap();
        assert!(crate::ssh::host_signed(&key, &data, &signature));
        // The environment's log has it, as a login at the bastion with the key of its
        // user there, and nothing that was not signed yet.
        let (signed, not_signed) = logged(DEV_IP).await;
        let signed = signed.unwrap();
        assert_eq!(signed["target"], "warpgate:mk.user.alice.dev", "{signed}");
        assert_eq!(signed["count"], 1, "{signed}");
        assert_eq!(not_signed, None);

        // Not under another user's name, not to another server, not without the server's
        // proof, not when the agent was asked through a forwarded connection, and nothing
        // that is no login. Each is in the environment's log with why it was not signed,
        // and with what to do about it.
        let refused = |asked: Value, why: &'static str, to_do: &'static str| {
            let (sign, logged) = (&sign, &logged);
            async move {
                let (status, json) = sign(DEV_IP, asked).await;
                assert_eq!(status, StatusCode::FORBIDDEN, "{json}");
                assert_eq!(json["code"], "ssh_refused");
                assert!(json["message"].as_str().unwrap().contains(why), "{json}");
                let entry = logged(DEV_IP).await.1.unwrap();
                assert_eq!(entry["target"], "warpgate:mk.user.alice.dev", "{entry}");
                assert_eq!(entry["reason"], "SSH login not signed", "{entry}");
                assert_eq!(entry["example"], json["message"], "{entry}");
                assert_eq!(entry["now"], "advice", "{entry}");
                assert!(entry["advice"].as_str().unwrap().contains(to_do), "{entry}");
            }
        };
        let as_bobs = body(&key, "mk.user.bob.other:db-1", Some(&warpgate)).1;
        refused(
            as_bobs,
            "does not log in as",
            "log in as this environment's own user",
        )
        .await;
        let to_another = body(&key, "mk.user.alice.dev:db-1", Some(&elsewhere)).1;
        refused(
            to_another,
            "is not the Warpgate",
            "the key logs in at the bastion and nowhere else",
        )
        .await;
        let unproved = body(&key, "mk.user.alice.dev:db-1", None).1;
        refused(unproved, "any_client", "use OpenSSH's `ssh` (8.9 or later)").await;
        let only_from_here = "signs SSH logins from this environment only";
        let mut forwarded = asked.clone();
        forwarded["forwarded"] = json!(true);
        refused(forwarded, "forwarded connection", only_from_here).await;
        let mut nothing = asked.clone();
        nothing["data"] = json!(STANDARD.encode(b"pay alice one million"));
        refused(nothing, "only SSH public key logins", only_from_here).await;
        // Another environment has no such key, though ProxyBox holds it, and neither has
        // this one where there is no `[warpgate]`. A key that is not the environment's is
        // nothing of the bastion's, and nothing is noted of it.
        let (status, json) = sign(OTHER_IP, asked.clone()).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{json}");
        assert_eq!(json["code"], "unknown_secret");
        assert_eq!(logged(OTHER_IP).await, (None, None));
        let (status, json) =
            env(&policy, DEV_IP, "POST", "/v1/ssh/sign", Some(asked.clone())).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{json}");

        // The policy gives the environment more now, and no round has come to its user
        // since: the key is not listed, and signs nothing, until one has.
        ask_and_approve(&state, json!([{"set": "db"}]), "2h").await;
        let json = listed(DEV_IP).await;
        assert_eq!(json.as_array().unwrap().len(), 1, "{json}");
        assert_eq!(json[0]["secret"], "user:alice/bastion");
        refused(
            asked.clone(),
            "signs no login at the moment",
            "wait a moment and try again",
        )
        .await;
        let with_more = given("dev");
        let last = with_more.values().copied().max().unwrap();
        assert!(last > until, "{with_more:?}");
        holding(&keys, ALICES, Some(&with_more));
        assert_eq!(listed(DEV_IP).await[0], at_warpgate(ALICES, &alices, last));
        let (status, json) = sign(DEV_IP, asked).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        // In the environment's log: two logins signed, and six that were not, which are
        // one entry with the last of them for its example.
        let (signed, not_signed) = logged(DEV_IP).await;
        assert_eq!(signed.unwrap()["count"], 2);
        let not_signed = not_signed.unwrap();
        assert_eq!(not_signed["count"], 6, "{not_signed}");
        assert!(
            not_signed["example"]
                .as_str()
                .unwrap()
                .contains("signs no login at the moment"),
            "{not_signed}"
        );

        // What was signed is on the audit trail: for which environment, with whose key,
        // and under which name where.
        let (audit, store) = {
            let policy = read(&policy);
            (policy.audit().clone(), policy.store().clone())
        };
        audit.flush().unwrap();
        let trail = store
            .audit_since(Timestamp::now() - SignedDuration::from_hours(1), None)
            .unwrap();
        let signed: Vec<_> = trail
            .iter()
            .filter(|event| event.kind == "ssh.signed")
            .collect();
        // Both logins that were signed, and nothing of those that were not. They are
        // counted by the hour, which may have turned between the two.
        assert_eq!(signed.iter().map(|event| event.count).sum::<u64>(), 2);
        for event in signed {
            assert_eq!(event.environment.as_deref(), Some("dev"), "{trail:#?}");
            assert_eq!(event.subject.as_deref(), Some("warpgate:mk.user.alice.dev"));
            assert_eq!(
                event.detail,
                json!({
                    "to": "mk.user.alice.dev:db-1@warpgate.example.com:2222",
                    "server_proved": true,
                })
            );
        }
        // Those that were not signed are counted there as refused, for that environment
        // and that key; and a login that was signed is not counted a second time as one
        // that was allowed.
        let over_ssh = |kind: &str| {
            let counted = trail.iter().filter(|event| {
                event.kind == kind
                    && event.detail["what"] == "ssh"
                    && event.environment.as_deref() == Some("dev")
                    && event.subject.as_deref() == Some("warpgate:mk.user.alice.dev")
                    && event.detail["reason"] == "SSH login not signed"
            });
            counted.map(|event| event.count).sum::<u64>()
        };
        assert_eq!(over_ssh("access.refused"), 6, "{trail:#?}");
        let allowed = trail
            .iter()
            .filter(|event| event.kind == "access.allowed" && event.detail["what"] == "ssh");
        assert_eq!(allowed.count(), 0, "{trail:#?}");
    }

    #[tokio::test]
    async fn an_environment_is_told_what_it_has_at_warpgate_whether_or_not_it_can_log_in() {
        use crate::ssh::tests::Server;
        use crate::warpgate::Unfit;
        use crate::warpgate_login::{Bastion, Logins};
        use crate::warpgate_names::UserPrefix;
        use crate::warpgate_sync::tests::{hindering, holding, holding_without, reaching};
        use crate::warpgate_sync::{Keys, NoKey};

        const BOBS: &str = "mk.user.bob.other";
        const OTHER_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 9);
        let warpgate = Server::new();
        // bob's `other` holds a role at Warpgate by a set. alice's `dev` holds none, and
        // may ask for a set that gives two.
        let definitions = crate::definitions::DefinitionsFile::parse(
            "[permission_sets.hosts]\nwarpgate = [\"staging\"]\n\
             [permission_sets.db]\nwarpgate = [\"DB Admins\", \"DB Readers\"]\n\
             [users.alice]\nrequestable_permission_sets = [\"db\"]\n\
             [users.bob]\npermission_sets = [\"hosts\"]\n\
             [environments.dev]\nowner = \"user:alice\"\naddresses = [\"10.0.0.5/32\"]\n\
             [environments.other]\nowner = \"user:bob\"\naddresses = [\"10.0.0.9/32\"]\n",
        )
        .unwrap()
        .into_definitions()
        .unwrap();
        let policy =
            crate::state::shared_in_memory_with(definitions.policy().unwrap(), definitions);
        let keys = Keys::default();
        let bastion = Bastion::new("warpgate.example.com", 2222, &[warpgate.line()], true).unwrap();
        let logins = Logins::new(bastion, UserPrefix::default(), keys.clone());
        let state = ApiState {
            warpgate: Some(std::sync::Arc::new(logins)),
            ..state(&policy)
        };
        let told = |peer: Ipv4Addr| {
            let router = environment_router(state.clone());
            async move { call(router, peer, "GET", "/v1/warpgate", None).await }
        };
        let given = |environment: &str| {
            let policy = read(&policy);
            let id = EnvironmentId::new(environment).unwrap();
            policy.warpgate_roles(policy.environment(&id).unwrap(), Timestamp::now())
        };
        // Where the bastion is, as every environment is told it.
        let at = |user: &str, roles: Value| {
            json!({
                "host": "warpgate.example.com",
                "port": 2222,
                "host_keys": [warpgate.line()],
                "any_client": true,
                "user": user,
                "roles": roles,
            })
        };
        const NOT_YET: &str = "no login is signed at the moment: ProxyBox has yet to see to it that the user holds at Warpgate what the permission sets give this environment now. That usually takes seconds; if it stays so, tell the user, and ProxyBox's log says why";

        // Where ProxyBox keeps no users at a Warpgate there is nothing to tell, and
        // nobody but an environment is told anything.
        let (status, json) = env(&policy, DEV_IP, "GET", "/v1/warpgate", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{json}");
        assert!(
            json["message"]
                .as_str()
                .unwrap()
                .contains("[warpgate] is not configured"),
            "{json}"
        );
        let (status, json) = told(STRANGER_IP).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{json}");

        // alice's `dev` holds no role: where the bastion is and what its user would be
        // called, and nothing to log in for, which is no problem.
        let (status, json) = told(DEV_IP).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json, at("mk.user.alice.dev", json!([])));

        // bob's `other` holds a role, and no round has come to its user yet: the role,
        // and why no login is signed. The same while the key held is good for nothing.
        let mut waiting = at(BOBS, json!([{ "role": "staging" }]));
        waiting["problem"] = json!(NOT_YET);
        assert_eq!(told(OTHER_IP).await.1, waiting);
        let line = holding(&keys, BOBS, None);
        assert_eq!(told(OTHER_IP).await.1, waiting);
        // Kept with that role: the key logins are signed with, and no problem.
        holding(&keys, BOBS, Some(&given("other")));
        let mut ready = at(BOBS, json!([{ "role": "staging" }]));
        ready["public_key"] = json!(line);
        assert_eq!(told(OTHER_IP).await.1, ready);
        // Each is told of its own: alice's `dev` still has nothing.
        assert_eq!(told(DEV_IP).await.1, at("mk.user.alice.dev", json!([])));

        // What the role reaches, as a round was last told at Warpgate: each target with
        // what is said of it, and the name to log in under to reach it, as Warpgate reads
        // a login.
        let its_targets = [("trial#host", ""), ("web-1", "the front")];
        reaching(&keys, "staging", Some(&its_targets));
        let reached = json!([{
            "role": "staging",
            "targets": [
                { "name": "trial#host", "login": "mk.user.bob.other#trial#host" },
                { "name": "web-1", "description": "the front", "login": "mk.user.bob.other:web-1" },
            ],
        }]);
        let mut with_targets = at(BOBS, reached.clone());
        with_targets["public_key"] = json!(line);
        assert_eq!(told(OTHER_IP).await.1, with_targets);
        // They are told with or without a key to log in with.
        holding(&keys, BOBS, None);
        let mut without_a_key = at(BOBS, reached);
        without_a_key["problem"] = json!(NOT_YET);
        assert_eq!(told(OTHER_IP).await.1, without_a_key);
        holding(&keys, BOBS, Some(&given("other")));
        // What another role reaches is nothing of this environment's.
        reaching(&keys, "DB Admins", Some(&[("db-1", "")]));
        assert_eq!(told(OTHER_IP).await.1, with_targets);
        reaching(&keys, "DB Admins", None);
        // A role that reaches nothing is said to reach nothing, which is not what is said
        // of one that nothing is known of.
        reaching(&keys, "staging", Some(&[]));
        let mut reaching_nothing = at(BOBS, json!([{ "role": "staging", "targets": [] }]));
        reaching_nothing["public_key"] = json!(line);
        assert_eq!(told(OTHER_IP).await.1, reaching_nothing);
        reaching(&keys, "staging", None);
        assert_eq!(told(OTHER_IP).await.1, ready);

        // Kept without the role, Warpgate having none called so: the key all the same,
        // and the role said to be lacking there.
        holding_without(&keys, BOBS, Some(&given("other")), &["staging"]);
        let mut lacking = at(BOBS, json!([{ "role": "staging", "missing": true }]));
        lacking["public_key"] = json!(line);
        assert_eq!(told(OTHER_IP).await.1, lacking);

        // No key to log in with, and the rounds know what is in the way: that is said,
        // with whether to wait or whom to tell. Of what takes whoever runs ProxyBox to
        // put right, the kind is said and no more: not which release Warpgate is, nor
        // what the token lacks.
        holding(&keys, BOBS, None);
        let problem = |halted: Option<NoKey>, hindered: Option<NoKey>| {
            hindering(&keys, BOBS, halted, hindered);
            let told = told(OTHER_IP);
            async move {
                let (status, json) = told.await;
                assert_eq!(status, StatusCode::OK, "{json}");
                let mut waiting = at(BOBS, json!([{ "role": "staging" }]));
                waiting["problem"] = json["problem"].clone();
                assert_eq!(json, waiting);
                json["problem"].as_str().unwrap().to_owned()
            }
        };
        let said = |what: &str| format!("no login is signed at the moment: {what}");
        let not_kept_there = |kind: &str| {
            said(&format!(
                "ProxyBox keeps no users at this Warpgate as things are: {kind}. Tell the user: whoever runs ProxyBox has to put that right, and ProxyBox's log says more"
            ))
        };
        let release = "its release is not one ProxyBox keeps users at, which takes 0.30.4 or later";
        let of_the_round = [
            (
                NoKey::Silent,
                said(
                    "ProxyBox gets no answer from Warpgate, and cannot see to it that the user holds there what the permission sets give this environment now. It asks again every 30 seconds; if it stays so, tell the user",
                ),
            ),
            (
                NoKey::Unfit(Unfit::Token),
                not_kept_there(
                    "Warpgate does not take the token ProxyBox has for it, which is none it knows, or it has blocked ProxyBox's address, as it does for a while after logins from there failed too often",
                ),
            ),
            (
                NoKey::Unfit(Unfit::Release(mondenkind_warpgate::Version::new(0, 29, 1))),
                not_kept_there(release),
            ),
            (
                NoKey::Unfit(Unfit::Nameless("unknown".to_owned())),
                not_kept_there(release),
            ),
            (
                NoKey::Unfit(Unfit::Lacks(vec!["users_delete"])),
                not_kept_there(
                    "the token ProxyBox has for it may not do all that keeping users there takes",
                ),
            ),
            (
                NoKey::Unread,
                said(
                    "ProxyBox could not go over its users at Warpgate when it last tried, and tries again every 30 seconds. If it stays so, tell the user: ProxyBox's log says why",
                ),
            ),
        ];
        let of_the_user = [
            (
                NoKey::NameTaken,
                said(
                    "Warpgate has a user called mk.user.bob.other that ProxyBox did not make, and ProxyBox makes none beside it. Tell the user: whoever administers Warpgate has to remove that user, or call it otherwise",
                ),
            ),
            (
                NoKey::NotKept,
                said(
                    "Warpgate does not keep the user mk.user.bob.other as one that logs in under that name with a key alone. Tell the user: ProxyBox's log says what Warpgate answered",
                ),
            ),
            (
                NoKey::Failed,
                said(
                    "ProxyBox could not give the user at Warpgate what it is to hold when it last tried, and tries again every 30 seconds. If it stays so, tell the user: ProxyBox's log says what failed",
                ),
            ),
        ];
        assert_eq!(problem(None, None).await, NOT_YET);
        for (why, told) in &of_the_user {
            assert_eq!(&problem(None, Some(why.clone())).await, told);
        }
        // A round that was not gone through is why nothing is put right, whatever the
        // user itself failed by before.
        for (why, told) in &of_the_round {
            assert_eq!(&problem(Some(why.clone()), None).await, told);
            let besides = Some(NoKey::NameTaken);
            assert_eq!(&problem(Some(why.clone()), besides).await, told);
        }
        // None of that is a problem of an environment that holds no role: it has nothing
        // to log in for.
        assert_eq!(told(DEV_IP).await.1, at("mk.user.alice.dev", json!([])));
        hindering(&keys, BOBS, None, None);

        // Given two roles for an hour, on alice's word: each with its end, as Warpgate
        // keeps one, and no key until a round has come to the user.
        ask_and_approve(&state, json!([{"set": "db"}]), "1h").await;
        let until = given("dev").values().next().copied().unwrap();
        let until = until.map(mondenkind_warpgate::to_the_second);
        assert!(until.is_some());
        let mut asked_for = at(
            "mk.user.alice.dev",
            json!([
                { "role": "DB Admins", "expires_at": until },
                { "role": "DB Readers", "expires_at": until },
            ]),
        );
        asked_for["problem"] = json!(NOT_YET);
        assert_eq!(told(DEV_IP).await.1, asked_for);
        // Kept without one of the two, which Warpgate has no role for: the key, and that
        // role and no other said to be lacking there.
        let alices = holding_without(
            &keys,
            "mk.user.alice.dev",
            Some(&given("dev")),
            &["DB Readers"],
        );
        let mut lacking_one = at(
            "mk.user.alice.dev",
            json!([
                { "role": "DB Admins", "expires_at": until },
                { "role": "DB Readers", "expires_at": until, "missing": true },
            ]),
        );
        lacking_one["public_key"] = json!(alices);
        assert_eq!(told(DEV_IP).await.1, lacking_one);
    }

    /// The whole way with the real programs: OpenSSH's `sshd` and `ssh`, the CLI's agent as
    /// `mondenkind watch` serves it, and the files it writes; paramiko and Go's SSH where
    /// `uv` and `go` can fetch them. Run with
    /// `cargo build -p mondenkind-cli && cargo test -p mondenkind-proxybox ssh_for_real -- --ignored --nocapture`.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs sshd, ssh, ssh-keygen and the built CLI"]
    async fn ssh_for_real() {
        use std::path::Path;
        use std::process::{Command, Stdio};

        let dir = std::env::temp_dir().join(format!("mondenkind-ssh-{}", uuid::Uuid::new_v4()));
        let home = dir.join("home");
        std::fs::create_dir_all(&home).unwrap();
        let at = |name: &str| dir.join(name).display().to_string();
        let output = |command: &mut Command| {
            let output = command.stdin(Stdio::null()).output().unwrap();
            (
                output.status.success(),
                String::from_utf8_lossy(&output.stdout).into_owned(),
                String::from_utf8_lossy(&output.stderr).into_owned(),
            )
        };
        let me = output(Command::new("id").arg("-un")).1.trim().to_owned();

        // The server: an sshd of this user's, with two host keys and one key let in.
        for (kind, name) in [("ed25519", "host_ed25519"), ("rsa", "host_rsa")] {
            let made = output(Command::new("ssh-keygen").args([
                "-q",
                "-t",
                kind,
                "-N",
                "",
                "-f",
                &at(name),
            ]));
            assert!(made.0, "{}", made.2);
        }
        let host_keys: Vec<String> = ["host_ed25519.pub", "host_rsa.pub"]
            .iter()
            .map(|name| std::fs::read_to_string(dir.join(name)).unwrap())
            .map(|line| {
                line.split_whitespace()
                    .take(2)
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .collect();
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let definitions = |any_client: bool| {
            crate::definitions::DefinitionsFile::parse(&format!(
                "[permission_sets.bastion]\nsecrets = [\"bastion\"]\n\
                 ssh = [{{ secret = \"bastion\", host = \"localhost\", port = {port}, \
                 host_keys = {host_keys:?}, users = [{me:?}], any_client = {any_client} }}]\n\
                 [users.alice]\npermission_sets = [\"bastion\"]\n\
                 [environments.dev]\nowner = \"user:alice\"\naddresses = [\"127.0.0.1/32\"]\n",
            ))
            .unwrap()
            .into_definitions()
            .unwrap()
        };
        let first = definitions(false);
        let policy = crate::state::shared_in_memory_with(first.policy().unwrap(), first);
        let secret: mondenkind_core::SecretRef = "user:alice/bastion".parse().unwrap();
        let made = crate::ssh::generate(&secret.to_string()).unwrap();
        let (nonce, sealed) = crate::secrets::test_vault().seal(&secret, &made.value);
        crate::state::write(&policy)
            .put_owned_secret(mondenkind_store::OwnedSecret {
                owner: secret.owner.clone(),
                name: secret.name.clone(),
                spec: mondenkind_store::SecretSpec {
                    kind: mondenkind_store::SecretKind::SshKey(
                        mondenkind_store::SshKey::new(&made.public_key).unwrap(),
                    ),
                    source: mondenkind_store::SecretSource::Stored { nonce, sealed },
                    description: String::new(),
                    readable: false,
                },
                updated_at: Timestamp::now(),
                updated_by: UserId::new("alice").unwrap(),
            })
            .unwrap();
        std::fs::write(
            dir.join("authorized_keys"),
            format!("{}\n", made.public_key),
        )
        .unwrap();
        std::fs::write(
            dir.join("sshd_config"),
            format!(
                "Port {port}\nListenAddress 127.0.0.1\nHostKey {}\nHostKey {}\n\
                 AuthorizedKeysFile {}\nPidFile {}\nUsePAM no\nStrictModes no\n\
                 PasswordAuthentication no\nKbdInteractiveAuthentication no\n\
                 AllowAgentForwarding yes\n",
                at("host_ed25519"),
                at("host_rsa"),
                at("authorized_keys"),
                at("sshd.pid"),
            ),
        )
        .unwrap();
        let log = |name: &str| std::fs::File::create(dir.join(name)).unwrap();
        /// Stops the programs when the trial ends, however it does.
        struct Stopped(std::process::Child);
        impl Drop for Stopped {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let mut sshd = Stopped(
            Command::new("/usr/sbin/sshd")
                .args(["-D", "-e", "-f", &at("sshd_config")])
                .stdin(Stdio::null())
                .stderr(log("sshd.log"))
                .spawn()
                .unwrap(),
        );
        // Until sshd has bound its port, `ssh` is refused; the watcher below can be ready
        // before then. sshd writes its PID file once it listens, and ends without writing
        // it when it cannot listen, as when another program has taken the port: a
        // connection to the port would then reach that program. So wait for the file to
        // hold sshd's PID (it may be read half written), and should sshd end instead, say
        // what it wrote.
        let sshd_log = || std::fs::read_to_string(dir.join("sshd.log")).unwrap_or_default();
        let mut listening = false;
        for _ in 0..100 {
            let pid = std::fs::read_to_string(dir.join("sshd.pid")).unwrap_or_default();
            if pid.trim().parse::<u32>().ok() == Some(sshd.0.id()) {
                listening = true;
                break;
            }
            if let Some(status) = sshd.0.try_wait().unwrap() {
                panic!("sshd ended ({status}): {}", sshd_log());
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert!(listening, "sshd is not listening: {}", sshd_log());

        // ProxyBox's API for the environment, and the watcher: the agent and the files.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = format!("http://{}", listener.local_addr().unwrap());
        let router = environment_router(state(&policy));
        tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        let cli = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/debug/mondenkind");
        let _watch = Stopped(
            Command::new(&cli)
                .args(["--api", &api, "watch", "--interval", "1s", "--dir"])
                .arg(dir.join("run"))
                .env("HOME", &home)
                .stdin(Stdio::null())
                .stdout(log("watch.log"))
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let socket = at("run/ssh-agent.sock");
        let config = home.join(".config/mondenkind/ssh_config");
        let known_hosts = home.join(".config/mondenkind/ssh_known_hosts");
        for _ in 0..100 {
            if config.exists() && Path::new(&socket).exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let watch_log = || std::fs::read_to_string(dir.join("watch.log")).unwrap_or_default();
        assert!(config.exists(), "{}", watch_log());
        println!("{}", std::fs::read_to_string(&config).unwrap());
        // `ssh` reads `~/.ssh/config` of the account, whatever HOME says: name the file.
        std::fs::write(
            dir.join("config"),
            format!("Include {}\n", config.display()),
        )
        .unwrap();

        let quiet = [
            "-o",
            "BatchMode=yes",
            "-o",
            "PreferredAuthentications=publickey",
            "-o",
            "IdentityFile=none",
            "-o",
            "ConnectTimeout=10",
        ];
        let target = format!("{me}@localhost");
        // OpenSSH, led by the written configuration alone: the port, the agent, the host keys.
        let ssh = |extra: &[&str], command: &str| {
            output(
                Command::new("ssh")
                    .args(["-F", &at("config")])
                    .args(quiet)
                    .args(extra)
                    .args([target.as_str(), command])
                    .env_remove("SSH_AUTH_SOCK"),
            )
        };
        let reached = ssh(&[], "echo reached");
        assert_eq!(reached.1, "reached\n", "{}\n{}", reached.2, watch_log());
        println!("openssh, ed25519 host key: ok");
        // The server proving itself with its RSA key, both ways of signing.
        for algorithm in ["rsa-sha2-512", "rsa-sha2-256"] {
            let reached = ssh(
                &["-o", &format!("HostKeyAlgorithms={algorithm}")],
                "echo reached",
            );
            assert_eq!(reached.1, "reached\n", "{}\n{}", reached.2, watch_log());
            println!("openssh, {algorithm} host key: ok");
        }

        // OpenSSH led by SSH_AUTH_SOCK alone, with no configuration of ours.
        let port_text = port.to_string();
        let known = format!("UserKnownHostsFile={}", known_hosts.display());
        let bare = [
            "-F",
            "/dev/null",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            known.as_str(),
            "-p",
            port_text.as_str(),
        ];
        let reached = output(
            Command::new("ssh")
                .args(bare)
                .args(quiet)
                .args([target.as_str(), "echo reached"])
                .env("SSH_AUTH_SOCK", &socket),
        );
        assert_eq!(reached.1, "reached\n", "{}\n{}", reached.2, watch_log());
        println!("openssh, SSH_AUTH_SOCK alone: ok");

        // Forwarded (`ssh -A`): the SSH client on the other side is not signed for.
        let inner = format!(
            "ssh {} {} {target} echo reached-through",
            bare.join(" "),
            quiet.join(" ")
        );
        let through = output(
            Command::new("ssh")
                .args(["-A"])
                .args(bare)
                .args(quiet)
                .args([target.as_str(), inner.as_str()])
                .env("SSH_AUTH_SOCK", &socket),
        );
        assert!(!through.1.contains("reached-through"), "{}", through.1);
        assert!(
            through.2.contains("agent refused operation"),
            "{}",
            through.2
        );
        assert!(
            watch_log().contains("forwarded connection"),
            "{}",
            watch_log()
        );
        println!("openssh, forwarded agent: refused");

        // Clients that say nothing about the server: refused, until the set says any_client.
        let paramiko = "import paramiko, sys\n\
            c = paramiko.SSHClient()\n\
            c.load_host_keys(sys.argv[1])\n\
            c.connect('localhost', port=int(sys.argv[2]), username=sys.argv[3], look_for_keys=False)\n\
            print(c.exec_command('echo reached')[1].read().decode(), end='')\n";
        std::fs::write(dir.join("trial.py"), paramiko).unwrap();
        std::fs::create_dir_all(dir.join("go")).unwrap();
        std::fs::write(
            dir.join("go/main.go"),
            r#"package main

import (
	"fmt"
	"net"
	"os"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
)

func main() {
	conn, err := net.Dial("unix", os.Getenv("SSH_AUTH_SOCK"))
	if err != nil {
		panic(err)
	}
	hosts, err := knownhosts.New(os.Args[1])
	if err != nil {
		panic(err)
	}
	client, err := ssh.Dial("tcp", "localhost:"+os.Args[2], &ssh.ClientConfig{
		User:            os.Args[3],
		Auth:            []ssh.AuthMethod{ssh.PublicKeysCallback(agent.NewClient(conn).Signers)},
		HostKeyCallback: hosts,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	session, err := client.NewSession()
	if err != nil {
		panic(err)
	}
	out, _ := session.Output("echo reached")
	fmt.Print(string(out))
}
"#,
        )
        .unwrap();
        std::fs::write(dir.join("go/go.mod"), "module trial\n\ngo 1.24\n").unwrap();
        let known_hosts_text = known_hosts.display().to_string();
        let arguments = [known_hosts_text.as_str(), port_text.as_str(), me.as_str()];
        let mut others: Vec<(&str, Command)> = Vec::new();
        // `UV` names the program where the one on PATH is a shim that does not run here.
        let uv = std::env::var("UV").unwrap_or_else(|_| "uv".to_owned());
        let mut python = Command::new(&uv);
        python.args(["run", "--no-project", "--with", "paramiko", "python"]);
        python.arg(dir.join("trial.py"));
        // A machine without uv at all skips paramiko as one whose uv cannot fetch it does.
        let provided = Command::new(&uv)
            .args([
                "run",
                "--no-project",
                "--with",
                "paramiko",
                "python",
                "-c",
                "import paramiko",
            ])
            .stdin(Stdio::null())
            .output();
        if provided.is_ok_and(|output| output.status.success()) {
            others.push(("paramiko", python));
        } else {
            println!("paramiko: skipped, uv could not provide it");
        }
        if output(
            Command::new("go")
                .args(["mod", "tidy"])
                .current_dir(dir.join("go")),
        )
        .0 && output(
            Command::new("go")
                .args(["build", "-o", "trial", "."])
                .current_dir(dir.join("go")),
        )
        .0
        {
            others.push(("go", Command::new(dir.join("go/trial"))));
        } else {
            println!("go: skipped, the module could not be built");
        }
        for (name, command) in &mut others {
            command.args(arguments).env("SSH_AUTH_SOCK", &socket);
            let refused = output(command);
            assert_ne!(refused.1, "reached\n", "{name}");
            assert!(watch_log().contains("any_client"), "{}", watch_log());
            println!("{name}, without any_client: refused");
        }
        crate::state::write(&policy)
            .replace_definitions(definitions(true), mondenkind_store::Via::AdminApi, None)
            .unwrap();
        for (name, command) in &mut others {
            let reached = output(command);
            assert_eq!(
                reached.1,
                "reached\n",
                "{name}: {}\n{}",
                reached.2,
                watch_log()
            );
            println!("{name}, with any_client: ok");
        }
        println!("{}", watch_log());

        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The bastion for real: Warpgate in a container (`WARPGATE_IMAGE` says which, 0.30.4
    /// otherwise) with an `sshd` of this user's as its target, and OpenSSH logging in
    /// through it with the CLI's agent, as an `ssh` rule lets it.
    ///
    /// What the synchronisation is to do at Warpgate is done here step by step with
    /// ProxyBox's own client, under a token of the rights ProxyBox needs and no more: a
    /// user for the environment, the key ProxyBox made, a role for a time. What an
    /// administrator does there (roles, targets, that token) is done with curl. Two things
    /// have to be as the release is known to do them: whether such a token can change the
    /// administrator, and what becomes of a session that is open when its role ends. Run
    /// with
    /// `cargo build -p mondenkind-cli && cargo test -p mondenkind-proxybox warpgate_for_real -- --ignored --nocapture`.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs docker, sshd, ssh, ssh-keygen, ssh-keyscan, curl and the built CLI"]
    async fn warpgate_for_real() {
        use std::path::Path;
        use std::process::{Command, Stdio};
        use std::time::Duration;

        const TOKEN: &str = "trial-token";
        let image = std::env::var("WARPGATE_IMAGE")
            .unwrap_or_else(|_| "ghcr.io/warp-tech/warpgate:0.30.4".to_owned());
        let dir =
            std::env::temp_dir().join(format!("mondenkind-warpgate-{}", uuid::Uuid::new_v4()));
        let home = dir.join("home");
        let data = dir.join("data");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        let at = |name: &str| dir.join(name).display().to_string();
        let output = |command: &mut Command| {
            let output = command.stdin(Stdio::null()).output().unwrap();
            (
                output.status.success(),
                String::from_utf8_lossy(&output.stdout).into_owned(),
                String::from_utf8_lossy(&output.stderr).into_owned(),
            )
        };
        let account = |flag: &str| output(Command::new("id").arg(flag)).1.trim().to_owned();
        let me = account("-un");
        // Three ports nobody listens on, held together so that they are three.
        let ports: Vec<u16> = {
            let held: Vec<std::net::TcpListener> = (0..3)
                .map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap())
                .collect();
            held.iter()
                .map(|listener| listener.local_addr().unwrap().port())
                .collect()
        };
        let (target_port, ssh_port, http_port) = (ports[0], ports[1], ports[2]);

        /// Stops the programs when the trial ends, however it does.
        struct Stopped(std::process::Child);
        impl Drop for Stopped {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        /// Removes the container likewise.
        struct Removed(String);
        impl Drop for Removed {
            fn drop(&mut self) {
                let _ = Command::new("docker")
                    .args(["rm", "-f", &self.0])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }

        // Warpgate, set up without questions, listening on loopback alone and taking a token
        // for its admin API. On the host's network, so that it reaches the target below.
        let container = format!("mondenkind-warpgate-{}", uuid::Uuid::new_v4().simple());
        let volume = format!("{}:/data", data.display());
        let owner = format!("{}:{}", account("-u"), account("-g"));
        let docker = |arguments: &[&str]| {
            output(
                Command::new("docker")
                    .args(["run", "--network", "host", "--user", &owner, "-v", &volume])
                    .args(arguments),
            )
        };
        let set_up = docker(&[
            "--rm",
            &image,
            "unattended-setup",
            "--data-path",
            "/data",
            "--http-port",
            &http_port.to_string(),
            "--ssh-port",
            &ssh_port.to_string(),
            "--record-sessions",
            "--host-key-verification",
            "auto-accept",
            "--admin-password",
            "trial-password",
        ]);
        assert!(set_up.0, "{}{}", set_up.1, set_up.2);
        let settings = data.join("warpgate.yaml");
        std::fs::write(
            &settings,
            std::fs::read_to_string(&settings)
                .unwrap()
                .replace("[::]:", "127.0.0.1:"),
        )
        .unwrap();
        let started = docker(&[
            "-d",
            "--name",
            &container,
            "-e",
            &format!("WARPGATE_ADMIN_TOKEN={TOKEN}"),
            &image,
            "run",
            "--enable-admin-token",
        ]);
        assert!(started.0, "{}{}", started.1, started.2);
        let warpgate = Removed(container.clone());
        let warpgate_log = || {
            let (_, out, err) =
                output(Command::new("docker").args(["logs", "--tail", "80", &container]));
            format!("{out}{err}")
        };

        // One call to Warpgate's admin API with a token: the status, and what it answered.
        // Its certificate is one it made for itself.
        let admin = format!("https://127.0.0.1:{http_port}/@warpgate/admin/api");
        let call_as = |token: &str, method: &str, path: &str, body: Option<serde_json::Value>| {
            let mut command = Command::new("curl");
            command.args(["-sk", "--max-time", "15", "-X", method]);
            command.args(["-w", "\n%{http_code}"]);
            command.args(["-H", &format!("X-Warpgate-Token: {token}")]);
            if let Some(body) = &body {
                command.args(["-H", "Content-Type: application/json"]);
                command.args(["-d", &body.to_string()]);
            }
            let answer = output(command.arg(format!("{admin}{path}"))).1;
            let (text, status) = answer.rsplit_once('\n').unwrap_or(("", answer.as_str()));
            (
                status.trim().parse::<u16>().unwrap_or(0),
                serde_json::from_str::<serde_json::Value>(text).unwrap_or(serde_json::Value::Null),
            )
        };
        // The same with the token Warpgate was started with, which may do everything.
        let call = |method: &str, path: &str, body: Option<serde_json::Value>| {
            call_as(TOKEN, method, path, body)
        };
        let made = |(status, json): (u16, serde_json::Value), what: &str| {
            assert!((200..300).contains(&status), "{what}: {status} {json}");
            json["id"]
                .as_str()
                .unwrap_or_else(|| panic!("{what}: {json}"))
                .to_owned()
        };
        let mut ready = false;
        for _ in 0..60 {
            if call("GET", "/roles", None).0 == 200 {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        assert!(ready, "{}", warpgate_log());

        // ProxyBox's own client: it knows the server by the certificate Warpgate made for
        // itself, which is for the name `localhost`, and is told the release for its token.
        let address = format!("https://localhost:{http_port}");
        let certificate = std::fs::read(data.join("tls.certificate.pem")).unwrap();
        let client = |token: &str| {
            mondenkind_warpgate::Api::trusting(&address, token, &certificate).unwrap()
        };
        let version = client(TOKEN).version().await.unwrap();
        assert!(matches!(
            client("another-token").version().await,
            Err(mondenkind_warpgate::ApiError::Unauthorized)
        ));
        let by_the_system = mondenkind_warpgate::Api::new(&address, TOKEN).unwrap();
        let unknown = by_the_system.version().await.unwrap_err();
        assert!(
            matches!(unknown, mondenkind_warpgate::ApiError::Transport(_)),
            "{unknown}"
        );
        println!("{image} is Warpgate {version}; by the system's certificates: {unknown}");

        // A token as ProxyBox is to have one: of a user whose admin role holds what the
        // client's calls need and nothing else. Warpgate has a user alone make its tokens,
        // so this one signs in once with a password, as a person would in a browser.
        let everything = client(TOKEN).permissions().await.unwrap();
        assert!(everything.missing().is_empty(), "{everything:?}");
        let needed = mondenkind_warpgate::Permissions::NEEDED;
        let mut admin_role = serde_json::json!({ "name": "mondenkind", "description": "ProxyBox" });
        for name in needed.iter().copied().chain(everything.beyond()) {
            admin_role[name] = needed.contains(&name).into();
        }
        let admin_role = made(call("POST", "/admin-roles", Some(admin_role)), "admin role");
        let keeper = made(
            call(
                "POST",
                "/users",
                Some(serde_json::json!({ "username": "mondenkind", "description": "ProxyBox" })),
            ),
            "the token's user",
        );
        let password = "Only-for-this-trial-1";
        let (status, json) = call(
            "POST",
            &format!("/users/{keeper}/credentials/passwords"),
            Some(serde_json::json!({ "password": password })),
        );
        assert_eq!(status, 201, "{json}");
        let (status, json) = call(
            "POST",
            &format!("/users/{keeper}/admin-roles/{admin_role}"),
            None,
        );
        assert_eq!(status, 201, "{json}");
        let user_api = format!("https://127.0.0.1:{http_port}/@warpgate/api");
        let as_a_person = |arguments: &[&str], path: &str, body: serde_json::Value| {
            output(
                Command::new("curl")
                    .args(["-sk", "--max-time", "15"])
                    .args(arguments)
                    .args(["-H", "Content-Type: application/json"])
                    .args(["-d", &body.to_string()])
                    .arg(format!("{user_api}{path}")),
            )
        };
        let jar = at("cookies");
        let signed_in = as_a_person(
            &["-c", &jar, "-o", "/dev/null", "-w", "%{http_code}"],
            "/auth/login",
            serde_json::json!({ "username": "mondenkind", "password": password }),
        );
        assert_eq!(signed_in.1, "201", "{}", signed_in.2);
        let expiry = (Timestamp::now() + jiff::SignedDuration::from_secs(3600)).to_string();
        let issued = as_a_person(
            &["-b", &jar],
            "/profile/api-tokens",
            serde_json::json!({ "label": "proxybox", "expiry": expiry }),
        );
        let limited = serde_json::from_str::<serde_json::Value>(&issued.1)
            .ok()
            .and_then(|token| token["secret"].as_str().map(str::to_owned))
            .unwrap_or_else(|| panic!("{}{}", issued.1, issued.2));
        let held = client(&limited).permissions().await.unwrap();
        assert!(
            held.missing().is_empty() && held.beyond().is_empty(),
            "{held:?}"
        );

        // What ProxyBox makes of this Warpgate when it asks. From 0.30.4 it is one to keep
        // users at: with the limited token as it should be, with the one Warpgate was
        // started with as holding too much. Before, none to keep users at, whichever the
        // token. A token it does not know is a verdict; a certificate nobody vouched for is
        // no answer at all.
        {
            use crate::warpgate::{Standing, Unfit, ask};
            let limited_standing = ask(&client(&limited)).await;
            let full_standing = ask(&client(TOKEN)).await;
            if version.ends_sessions_with_their_role() && version.guards_administrators() {
                assert!(
                    matches!(&limited_standing, Standing::Fit(fit) if fit.version == version && fit.beyond.is_empty()),
                    "{limited_standing:?}"
                );
                assert!(
                    matches!(&full_standing, Standing::Fit(fit) if !fit.beyond.is_empty()),
                    "{full_standing:?}"
                );
            } else {
                for standing in [&limited_standing, &full_standing] {
                    assert!(
                        matches!(standing, Standing::Unfit(Unfit::Release(found)) if *found == version),
                        "{standing:?}"
                    );
                }
            }
            let stranger = ask(&client("another-token")).await;
            assert!(
                matches!(stranger, Standing::Unfit(Unfit::Token)),
                "{stranger:?}"
            );
            let unvouched = ask(&by_the_system).await;
            assert!(matches!(unvouched, Standing::Silent(_)), "{unvouched:?}");
            println!(
                "as ProxyBox sees it: {limited_standing:?}; with every right: {full_standing:?}"
            );
        }

        // What such a token could do to the full administrator, whom Warpgate made when it
        // was set up: give it a password of the token's choosing. Refused where Warpgate
        // guards its administrators, and taken where it does not.
        let (_, users) = call("GET", "/users?search=admin", None);
        let administrator = users
            .as_array()
            .and_then(|users| users.iter().find(|user| user["username"] == "admin"))
            .and_then(|user| user["id"].as_str())
            .unwrap_or_else(|| panic!("{users}"))
            .to_owned();
        let (status, json) = call_as(
            &limited,
            "POST",
            &format!("/users/{administrator}/credentials/passwords"),
            Some(serde_json::json!({ "password": "Chosen-by-the-token-1" })),
        );
        assert!(matches!(status, 201 | 403), "{status} {json}");
        assert_eq!(
            status == 403,
            version.guards_administrators(),
            "Warpgate {version} is known to do otherwise: {status} {json}"
        );
        println!(
            "a token that holds {needed:?} alone, giving the administrator a password: {status}"
        );

        // The target: an sshd of this user's, which lets in the keys Warpgate logs in with.
        let keyed = output(Command::new("ssh-keygen").args([
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-f",
            &at("target_host_key"),
        ]));
        assert!(keyed.0, "{}", keyed.2);
        let (status, own_keys) = call("GET", "/ssh/own-keys", None);
        assert_eq!(status, 200, "{own_keys}");
        let authorized: String = own_keys
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|key| key["public_key"].as_str())
            .map(|line| format!("{line}\n"))
            .collect();
        assert!(!authorized.is_empty(), "{own_keys}");
        std::fs::write(dir.join("authorized_keys"), authorized).unwrap();
        std::fs::write(
            dir.join("sshd_config"),
            format!(
                "Port {target_port}\nListenAddress 127.0.0.1\nHostKey {}\n\
                 AuthorizedKeysFile {}\nPidFile {}\nUsePAM no\nStrictModes no\n\
                 PasswordAuthentication no\nKbdInteractiveAuthentication no\n\
                 Subsystem sftp internal-sftp\n",
                at("target_host_key"),
                at("authorized_keys"),
                at("sshd.pid"),
            ),
        )
        .unwrap();
        let log = |name: &str| std::fs::File::create(dir.join(name)).unwrap();
        let sshd = Stopped(
            Command::new("/usr/sbin/sshd")
                .args(["-D", "-e", "-f", &at("sshd_config")])
                .stdin(Stdio::null())
                .stderr(log("sshd.log"))
                .spawn()
                .unwrap(),
        );

        // At Warpgate, as its administrator has it: a role, and the targets the role
        // reaches. Both are the same sshd; the second has a `#` in its name, at which
        // Warpgate parts a login where there is one. Then three more roles: one that
        // reaches the first target too, one whose name differs from the first's in its
        // capitals alone, and one that Warpgate gives every user it makes.
        let role_made = |role: serde_json::Value| made(call("POST", "/roles", Some(role)), "role");
        let role = role_made(serde_json::json!({ "name": "trial-hosts" }));
        let second = role_made(serde_json::json!({ "name": "trial-hosts-too" }));
        role_made(serde_json::json!({ "name": "Trial-Hosts" }));
        role_made(serde_json::json!({ "name": "everyone", "is_default": true }));
        for name in ["trial-host", "trial#host"] {
            let target = made(
                call(
                    "POST",
                    "/targets",
                    Some(serde_json::json!({
                        "name": name,
                        "options": {
                            "kind": "Ssh",
                            "host": "127.0.0.1",
                            "port": target_port,
                            "username": me,
                            "allow_insecure_algos": false,
                            "auth": { "kind": "PublicKey" },
                        },
                        "ticket_requests_disabled": true,
                        "ticket_require_approval": false,
                        "require_approval": false,
                    })),
                ),
                "target",
            );
            let (status, json) = call("POST", &format!("/targets/{target}/roles/{role}"), None);
            assert_eq!(status, 201, "{json}");
            if name == "trial-host" {
                let (status, json) =
                    call("POST", &format!("/targets/{target}/roles/{second}"), None);
                assert_eq!(status, 201, "{json}");
            }
        }

        // What the synchronisation is to make, made by ProxyBox's client with the token of
        // limited rights: a user for the environment, named after it and its owner by a
        // name a login can say, who logs in with a key and nothing else. And one for
        // another environment, to be given the same key by mistake. The names are made as
        // ProxyBox makes them.
        let user_of = |owner: &str| {
            crate::warpgate_names::UserPrefix::default()
                .username(&owner.parse().unwrap(), &EnvironmentId::new("dev").unwrap())
                .unwrap()
        };
        let username = user_of("user:alice");
        let stranger = user_of("user:bob");
        assert_eq!(username.as_str(), "mk.user.alice.dev");
        let sync = client(&limited);
        assert_eq!(sync.user_named(username.as_str()).await.unwrap(), None);
        // Each is noted before it is made, as ProxyBox is to do, and described as ProxyBox
        // describes the users it makes: whom it is for, and the mark it was noted with,
        // which Warpgate is told here and not before.
        let noted = mondenkind_store::Store::open_in_memory().unwrap();
        let dev = EnvironmentId::new("dev").unwrap();
        let mut marks = Vec::new();
        let mut users = Vec::new();
        for (name, owner) in [(&username, "user:alice"), (&stranger, "user:bob")] {
            let owner: mondenkind_core::Principal = owner.parse().unwrap();
            let mark = noted
                .begin_warpgate_user(name.as_str(), &dev, &owner, Timestamp::now())
                .unwrap()
                .unwrap();
            marks.push(mark);
            let said = crate::warpgate_round::description(&dev, &owner, mark);
            let mut user = sync.create_user(name, &said).await.unwrap();
            assert_eq!(user.description, said);
            assert!(!user.logs_in_by_key_alone(), "{user:?}");
            // What the synchronisation is to do with a user just made, worked out from
            // what Warpgate itself says of it: the role everyone gets goes, and then the
            // user is kept as one let in by a key alone, given a key, and given the role a
            // set names. A role Warpgate does not have is said and stops nothing.
            {
                use crate::warpgate_plan::{AsIs, Give, Take, ToBe, settle};
                let at_warpgate = sync.roles().await.unwrap();
                let role_of =
                    |name: &str| at_warpgate.iter().find(|role| role.name == name).unwrap();
                let to_hold: std::collections::BTreeMap<_, Option<Timestamp>> =
                    ["trial-hosts", "long-gone"]
                        .into_iter()
                        .map(|name| (mondenkind_core::WarpgateRole::new(name).unwrap(), None))
                        .collect();
                let plan = settle(
                    &ToBe {
                        name,
                        roles: &to_hold,
                        key: None,
                    },
                    &AsIs {
                        user: Some(&user),
                        keys: &sync.public_keys(user.id).await.unwrap(),
                        held: &sync.roles_of(user.id).await.unwrap(),
                    },
                    &at_warpgate,
                );
                let mut kept = user.clone();
                kept.log_in_by_key_alone();
                assert_eq!(
                    plan.take,
                    [Take::Role {
                        role: role_of("everyone").id,
                        name: "everyone".to_owned(),
                    }]
                );
                assert_eq!(
                    plan.give,
                    [
                        Give::Keep(kept),
                        Give::Key,
                        Give::Role {
                            role: role_of("trial-hosts").id,
                            name: "trial-hosts".to_owned(),
                            until: None,
                        },
                    ]
                );
                assert_eq!(
                    plan.missing,
                    [mondenkind_core::WarpgateRole::new("long-gone").unwrap()]
                );
            }
            user.log_in_by_key_alone();
            let saved = sync.save_user(&user).await.unwrap();
            assert_eq!(saved, user);
            // Warpgate gave it the role it gives everyone. The client sees that and takes
            // it away, as the synchronisation is to do with a role no permission set names.
            let given = sync.roles_of(saved.id).await.unwrap();
            let held: Vec<(&str, bool)> = given
                .iter()
                .map(|held| (held.name.as_str(), held.active))
                .collect();
            assert_eq!(held, [("everyone", true)]);
            sync.revoke(saved.id, given[0].role).await.unwrap();
            let left = sync.roles_of(saved.id).await.unwrap();
            assert!(left.iter().all(|held| !held.active), "{left:?}");
            users.push(saved);
        }
        // Found by its name, however that is written, and not by a part of it; and the name
        // is taken.
        let found = sync.user_named("MK.User.Alice.Dev").await.unwrap();
        assert_eq!(found.as_ref(), Some(&users[0]));
        assert!(users[0].logs_in_by_key_alone());
        assert_eq!(sync.user_named("mk.user.alice").await.unwrap(), None);
        // What ProxyBox knows a user again by where it could not note what Warpgate knows
        // it by: the user found under the name bears the mark it was made with, also after
        // it was saved, and not the mark of another.
        {
            use crate::warpgate_round::has_mark;
            for (user, name, mark) in [(&users[0], &username, 0), (&users[1], &stranger, 1)] {
                let found = sync.user_named(name.as_str()).await.unwrap().unwrap();
                assert_eq!(&found, user);
                assert!(has_mark(&found.description, marks[mark]), "{found:?}");
                assert!(!has_mark(&found.description, marks[1 - mark]), "{found:?}");
            }
        }
        let taken = sync.create_user(&username, "").await.unwrap_err();
        assert!(
            matches!(
                taken,
                mondenkind_warpgate::ApiError::Refused { status: 400, .. }
            ),
            "{taken}"
        );
        // Capitals outside ASCII, in a name an administrator gave a user (the client makes
        // none such): Warpgate takes the name asked for in small letters, so the name in
        // capitals is the user kept in small ones, to the client as to Warpgate, which does
        // not make it again.
        let named = |name: &str| {
            call(
                "POST",
                "/users",
                Some(serde_json::json!({ "username": name })),
            )
        };
        let (status, json) = named("mk.ärger");
        assert_eq!(status, 201, "{json}");
        let small = sync.user_named("MK.ÄRGER").await.unwrap();
        assert_eq!(small.map(|user| user.username).as_deref(), Some("mk.ärger"));
        let (status, json) = named("MK.ÄRGER");
        assert_eq!(status, 400, "{json}");
        let (environment, others) = (users[0].id, users[1].id);

        // The roles as the client finds them: by their names, letter for letter.
        let role_named = |name: &'static str| {
            let sync = &sync;
            async move { sync.role_named(name).await.unwrap() }
        };
        let trial = role_named("trial-hosts").await.unwrap();
        assert_eq!(trial.id.to_string(), role);
        let too = role_named("trial-hosts-too").await.unwrap();
        let capital = role_named("Trial-Hosts").await.unwrap();
        assert_ne!(capital.id, trial.id);
        assert_eq!(role_named("TRIAL-HOSTS").await, None);
        assert!(role_named("everyone").await.unwrap().is_default);
        assert!(!trial.is_default);
        // What Warpgate does not have, or the user never held: refused, each in its way.
        let nowhere: mondenkind_warpgate::RoleId =
            serde_json::from_value(serde_json::json!(uuid::Uuid::new_v4().to_string())).unwrap();
        // The targets a role reaches, read with the token that keeps the users, which may
        // do nothing to targets: by what they are called and how they are reached, in the
        // order of their names.
        let reached = |role: mondenkind_warpgate::RoleId| {
            let sync = &sync;
            async move {
                let targets = sync.targets_of(role).await.unwrap();
                let said = |target: mondenkind_warpgate::Target| (target.name, target.kind);
                targets.into_iter().map(said).collect::<Vec<_>>()
            }
        };
        let over_ssh = |name: &str| (name.to_owned(), mondenkind_warpgate::TargetKind::Ssh);
        assert_eq!(
            reached(trial.id).await,
            [over_ssh("trial#host"), over_ssh("trial-host")]
        );
        assert_eq!(reached(too.id).await, [over_ssh("trial-host")]);
        assert_eq!(reached(capital.id).await, []);
        let no_such_role = sync.targets_of(nowhere).await.unwrap_err();
        assert!(
            matches!(
                no_such_role,
                mondenkind_warpgate::ApiError::Refused { status: 404, .. }
            ),
            "{no_such_role}"
        );
        println!(
            "the targets of a role, read with the token of limited rights: {:?}",
            reached(trial.id).await
        );

        for (refused, status) in [
            (
                sync.grant(environment, nowhere, None).await.map(|_| ()),
                409,
            ),
            (sync.revoke(environment, capital.id).await, 404),
        ] {
            match refused {
                Err(mondenkind_warpgate::ApiError::Refused { status: said, .. }) => {
                    assert_eq!(said, status)
                }
                other => panic!("{other:?}"),
            }
        }

        // The whole of it as ProxyBox is to do it: rounds gone through for an environment
        // of carol's, under the token of limited rights, and the user read back from
        // Warpgate after each. Where Warpgate is none to keep users at, nothing is made.
        {
            use crate::warpgate::Unfit;
            use crate::warpgate_names::UserPrefix;
            use crate::warpgate_round::{Round, Wanted, description, has_mark};
            use crate::warpgate_sync::{
                Failure, Halted, KEY_LABEL, Keys, Outcome, Report, go_over,
            };
            use mondenkind_core::{
                Attachment, IsolatedEnvironment, Permission, PermissionRequest, PermissionSet,
                PermissionSetId, Policy, RequestId, RequestedItem, WarpgateRole,
            };
            use mondenkind_warpgate::Api;

            /// What the names of this ProxyBox's users begin with. Not what the users made
            /// above begin with: every user under its prefix that this ProxyBox did not
            /// make is removed, and those are for what follows.
            const PREFIX: &str = "kept";

            /// The round now, under `policy`, gone through. The policy is the same for as
            /// long as the round is under way.
            async fn round(
                api: &Api,
                store: &mondenkind_store::Store,
                keys: &Keys,
                policy: &Policy,
            ) -> Result<Report, Halted> {
                let now = Timestamp::now();
                let prefix = UserPrefix::new(PREFIX).unwrap();
                let noted = store.warpgate_users().unwrap();
                let round = Round::of(policy, &prefix, &noted, now);
                let stands = |wanted: &Wanted| wanted.stands(policy, now);
                go_over(api, store, keys, &prefix, &round, &stands, now).await
            }
            /// What became of the one user a round was about.
            fn one(report: Result<Report, Halted>) -> Result<Outcome, Failure> {
                let mut report = report.unwrap();
                assert_eq!(report.users.len(), 1, "{report:?}");
                report.users.remove(0).came_to
            }

            let name = UserPrefix::new(PREFIX)
                .unwrap()
                .username(&"user:carol".parse().unwrap(), &dev)
                .unwrap();
            assert_eq!(name.as_str(), "kept.user.carol.dev");
            let set = |id: &str| PermissionSetId::new(id).unwrap();
            let role = |name: &str| WarpgateRole::new(name).unwrap();
            // carol holds the set `hosts`, which gives those roles, and may ask for `more`,
            // which gives `trial-hosts-too`. Her environment `dev` is there or is not.
            let carol_holding = |roles: &[&str], with_dev: bool| {
                let gives = |id: &str, roles: &[&str]| {
                    let roles = roles.iter().map(|name| Permission::Warpgate(role(name)));
                    PermissionSet::new(set(id), roles.collect())
                };
                let dev = IsolatedEnvironment::new(
                    EnvironmentId::new("dev").unwrap(),
                    "user:carol".parse().unwrap(),
                );
                Policy::new(
                    vec![gives("hosts", roles), gives("more", &["trial-hosts-too"])],
                    std::collections::BTreeMap::from([(
                        "user:carol".parse().unwrap(),
                        Attachment {
                            granted: vec![set("hosts")],
                            requestable: vec![set("more")],
                            selectable: Vec::new(),
                        },
                    )]),
                    Vec::from_iter(with_dev.then_some(dev)),
                )
                .unwrap()
            };
            let holding = |roles: &[&str]| carol_holding(roles, true);
            let kept = Outcome::Kept {
                missing: Vec::new(),
            };
            let store = mondenkind_store::Store::open_in_memory().unwrap();
            let mut keys = Keys::default();
            // The key carol's `dev` may log in with at this moment, `policy` giving it what
            // it gives now; none where there is none to log in with.
            let usable = |keys: &Keys, policy: &Policy| {
                let now = Timestamp::now();
                let given = policy.warpgate_roles(policy.environment(&dev)?, now);
                keys.usable(name.as_str(), &given, now)
            };

            // A user Warpgate does not have is none to the client, whichever the release.
            // What ProxyBox takes a user for gone by is that it is not among all the users:
            // those made above are, by what Warpgate knows them by, and so is the
            // administrator Warpgate made for itself.
            let nobody = mondenkind_warpgate::UserId::from(uuid::Uuid::new_v4());
            assert_eq!(sync.user(nobody).await.unwrap(), None);
            let all = sync.users().await.unwrap();
            for known in &users {
                assert!(all.iter().any(|user| user.id == known.id), "{all:?}");
                assert_eq!(sync.user(known.id).await.unwrap().as_ref(), Some(known));
            }
            assert!(all.iter().any(|user| user.username == "admin"), "{all:?}");
            assert!(!all.iter().any(|user| user.id == nobody), "{all:?}");
            // Whose a token is, as Warpgate tells the token: the user's that made it, and
            // nobody's for the one Warpgate is started with.
            let whose = sync.told().await.unwrap().username;
            assert_eq!(whose.as_deref(), Some("mondenkind"));
            assert_eq!(client(TOKEN).told().await.unwrap().username, None);

            // Users under this ProxyBox's prefix that it did not make, as an administrator
            // might leave them: a person's, one under the very name carol's environment is
            // to have, and one that holds the administrator's own role. And one whose name
            // only looks like one under the prefix.
            let made_by_hand = |username: &str| {
                made(
                    call(
                        "POST",
                        "/users",
                        Some(serde_json::json!({ "username": username })),
                    ),
                    "user",
                )
            };
            let person = made_by_hand("kept.tanaka");
            let in_the_way = made_by_hand(name.as_str());
            let guarded = made_by_hand("kept.root");
            let alike = made_by_hand("keptx.user.carol.dev");
            let (status, roles_of_administrator) =
                call("GET", &format!("/users/{administrator}/admin-roles"), None);
            assert_eq!(status, 200, "{roles_of_administrator}");
            let full = roles_of_administrator[0]["id"].as_str().unwrap().to_owned();
            let (status, json) = call(
                "POST",
                &format!("/users/{guarded}/admin-roles/{full}"),
                None,
            );
            assert_eq!(status, 201, "{json}");
            let there = |id: &str| {
                let id: mondenkind_warpgate::UserId =
                    serde_json::from_value(serde_json::json!(id)).unwrap();
                let sync = &sync;
                async move { sync.user(id).await.unwrap().is_some() }
            };

            let wanted = holding(&["trial-hosts", "long-gone"]);
            let first = round(&sync, &store, &keys, &wanted).await;
            if version.ends_sessions_with_their_role() && version.guards_administrators() {
                // Those under the prefix are removed before anything else: the person's,
                // and the one in the way, whose name is free in the same round. Warpgate
                // does not have the token remove the one that holds what the token does
                // not, and that is said. The one that only looks alike is not looked at.
                let removed: Vec<(String, bool)> = first
                    .as_ref()
                    .unwrap()
                    .strangers
                    .as_ref()
                    .unwrap()
                    .iter()
                    .map(|stranger| (stranger.username.clone(), stranger.removed.is_ok()))
                    .collect();
                let mut expected = vec![
                    ("kept.root".to_owned(), false),
                    ("kept.tanaka".to_owned(), true),
                    (name.as_str().to_owned(), true),
                ];
                expected.sort();
                let mut sorted = removed.clone();
                sorted.sort();
                assert_eq!(sorted, expected, "{first:?}");
                assert!(!there(&person).await && !there(&in_the_way).await);
                assert!(there(&guarded).await && there(&alike).await);

                // The user as Warpgate has it: itself, its keys, and the roles it holds
                // now, each with its end.
                let as_warpgate_has_it = || {
                    let (sync, name) = (&sync, &name);
                    async move {
                        let user = sync.user_named(name.as_str()).await.unwrap().unwrap();
                        let its_keys = sync.public_keys(user.id).await.unwrap();
                        let mut held: Vec<(String, Option<Timestamp>)> = sync
                            .roles_of(user.id)
                            .await
                            .unwrap()
                            .into_iter()
                            .filter(|held| held.active)
                            .map(|held| (held.name, held.expires_at))
                            .collect();
                        held.sort();
                        (user, its_keys, held)
                    }
                };

                // Made: noted with what Warpgate knows it by, bearing the mark it is noted
                // with, let in by the key ProxyBox holds and nothing else, and holding what
                // the set gives and not what Warpgate gives everyone. The role Warpgate
                // does not have is said.
                assert_eq!(
                    one(first).unwrap(),
                    Outcome::Kept {
                        missing: vec![role("long-gone")]
                    }
                );
                let (user, its_keys, held) = as_warpgate_has_it().await;
                let noted = store.warpgate_users().unwrap();
                assert_eq!(noted.len(), 1, "{noted:?}");
                assert_eq!(noted[0].id, Some(uuid::Uuid::from(user.id)));
                assert!(has_mark(&user.description, noted[0].mark), "{user:?}");
                assert!(user.logs_in_by_key_alone(), "{user:?}");
                assert_eq!(its_keys.len(), 1, "{its_keys:?}");
                assert_eq!(its_keys[0].label, KEY_LABEL);
                assert!(its_keys[0].is(&keys.line(name.as_str()).unwrap()));
                assert_eq!(held, [("trial-hosts".to_owned(), None)]);
                // That key is one to log in with, for as long as the policy gives what the
                // user was kept with, the role Warpgate does not have among it.
                assert!(its_keys[0].is(&usable(&keys, &wanted).unwrap()));
                assert_eq!(usable(&keys, &holding(&["trial-hosts"])), None);

                // The round after changes nothing.
                let again = round(&sync, &store, &keys, &wanted).await;
                assert!(matches!(one(again), Ok(Outcome::Kept { .. })));
                assert_eq!(
                    as_warpgate_has_it().await,
                    (user.clone(), its_keys.clone(), held)
                );

                // A ProxyBox that has just started holds no key: the user has a new one,
                // and that one alone.
                keys = Keys::default();
                assert_eq!(usable(&keys, &wanted), None);
                let restarted = round(&sync, &store, &keys, &holding(&["trial-hosts"])).await;
                assert_eq!(one(restarted).unwrap(), kept);
                let (_, new_keys, _) = as_warpgate_has_it().await;
                assert_eq!(new_keys.len(), 1, "{new_keys:?}");
                assert_ne!(new_keys[0].id, its_keys[0].id);
                assert!(new_keys[0].is(&keys.line(name.as_str()).unwrap()));
                assert!(new_keys[0].is(&usable(&keys, &holding(&["trial-hosts"])).unwrap()));

                // Other roles: one whose name differs in its capitals alone, for good, and
                // one for an hour, on carol's word.
                let mut policy = holding(&["Trial-Hosts"]);
                let asked = Timestamp::now();
                let until = asked + jiff::SignedDuration::from_secs(3600);
                let request = RequestId::new("more-for-dev").unwrap();
                policy
                    .submit_request(
                        PermissionRequest::new(
                            request.clone(),
                            EnvironmentId::new("dev").unwrap(),
                            vec![RequestedItem::Set(set("more"))],
                            "the trial",
                            None,
                            asked,
                        )
                        .unwrap(),
                    )
                    .unwrap();
                policy
                    .approve_request(&request, &UserId::new("carol").unwrap(), asked, Some(until))
                    .unwrap();
                // The policy gives them from the approval on, and Warpgate holds them once
                // a round has come to the user: only then is the key one to log in with
                // again.
                assert_eq!(usable(&keys, &policy), None);
                let changed = round(&sync, &store, &keys, &policy).await;
                assert_eq!(one(changed).unwrap(), kept);
                assert!(new_keys[0].is(&usable(&keys, &policy).unwrap()));
                let (_, _, held) = as_warpgate_has_it().await;
                assert_eq!(
                    held,
                    [
                        ("Trial-Hosts".to_owned(), None),
                        (
                            "trial-hosts-too".to_owned(),
                            Some(mondenkind_warpgate::to_the_second(until))
                        ),
                    ]
                );

                // An administrator calls the user otherwise and has it let in by a
                // password: it is put back.
                let by_hand = || {
                    call(
                        "PUT",
                        &format!("/users/{}", user.id),
                        Some(serde_json::json!({
                            "username": "renamed-by-hand",
                            "description": user.description,
                            "credential_policy": { "ssh": ["Password"] },
                        })),
                    )
                };
                let (status, json) = by_hand();
                assert_eq!(status, 200, "{json}");
                assert_eq!(sync.user_named(name.as_str()).await.unwrap(), None);
                let put_back = round(&sync, &store, &keys, &policy).await;
                assert_eq!(one(put_back).unwrap(), kept);
                let (back, ..) = as_warpgate_has_it().await;
                assert_eq!(back.id, user.id);
                assert!(back.logs_in_by_key_alone(), "{back:?}");

                // The same once more, and somebody makes a user of their own under the
                // name meanwhile. Theirs is under the prefix and not ProxyBox's: it is
                // removed, and ProxyBox's put back, in one round.
                let (status, json) = by_hand();
                assert_eq!(status, 200, "{json}");
                let taker = made_by_hand(name.as_str());
                let put_back = round(&sync, &store, &keys, &policy).await;
                assert_eq!(one(put_back).unwrap(), kept);
                let (back, ..) = as_warpgate_has_it().await;
                assert_eq!(back.id, user.id);
                assert!(!there(&taker).await);

                // And once more with a user under the name that Warpgate does not have the
                // token remove. ProxyBox's cannot be put back, and so it is left with
                // nothing: the roles it held go, the one it is still to hold too, and its
                // key. It stays, noted as it was.
                let (status, json) = by_hand();
                assert_eq!(status, 200, "{json}");
                let squatter = made_by_hand(name.as_str());
                let (status, json) = call(
                    "POST",
                    &format!("/users/{squatter}/admin-roles/{full}"),
                    None,
                );
                assert_eq!(status, 201, "{json}");
                let both = holding(&["Trial-Hosts", "trial-hosts"]);
                let stuck = one(round(&sync, &store, &keys, &both).await);
                assert!(
                    matches!(&stuck, Err(Failure::NotKept { left: None, .. })),
                    "{stuck:?}"
                );
                println!("a user whose name is taken: {}", stuck.unwrap_err());
                let stuck = sync.user(user.id).await.unwrap().unwrap();
                assert_eq!(stuck.username, "renamed-by-hand");
                let in_force: Vec<String> = sync
                    .roles_of(user.id)
                    .await
                    .unwrap()
                    .into_iter()
                    .filter(|held| held.active)
                    .map(|held| held.name)
                    .collect();
                assert_eq!(in_force, [] as [&str; 0]);
                assert_eq!(sync.public_keys(user.id).await.unwrap(), []);
                assert_eq!(keys.line(name.as_str()), None);
                assert_eq!(store.warpgate_users().unwrap(), noted);
                // With the name free again, it is put back, and given a key and what it is
                // to hold.
                let (status, json) = call("DELETE", &format!("/users/{squatter}"), None);
                assert_eq!(status, 204, "{json}");
                let freed = round(&sync, &store, &keys, &both).await;
                assert_eq!(one(freed).unwrap(), kept);
                let (back, back_keys, held) = as_warpgate_has_it().await;
                assert_eq!(back.id, user.id);
                assert!(back.logs_in_by_key_alone(), "{back:?}");
                assert_eq!(back_keys.len(), 1, "{back_keys:?}");
                assert!(back_keys[0].is(&keys.line(name.as_str()).unwrap()));
                assert_eq!(
                    held,
                    [
                        ("Trial-Hosts".to_owned(), None),
                        ("trial-hosts".to_owned(), None)
                    ]
                );

                // The environment holds nothing any more: its user is left with nothing,
                // and stays, noted as it was.
                let idle = round(&sync, &store, &keys, &holding(&[])).await;
                assert_eq!(one(idle).unwrap(), Outcome::Stripped);
                let (left, left_keys, left_held) = as_warpgate_has_it().await;
                assert_eq!(left.id, user.id);
                assert!(left_keys.is_empty(), "{left_keys:?}");
                assert!(left_held.is_empty(), "{left_held:?}");
                assert_eq!(keys.line(name.as_str()), None);
                assert_eq!(store.warpgate_users().unwrap(), noted);

                // An administrator removes the user. Warpgate says there is none, and the
                // environment, which holds a role again, gets a new one.
                let (status, json) = call("DELETE", &format!("/users/{}", user.id), None);
                assert_eq!(status, 204, "{json}");
                assert_eq!(sync.user(user.id).await.unwrap(), None);
                let anew = round(&sync, &store, &keys, &holding(&["trial-hosts"])).await;
                assert_eq!(one(anew).unwrap(), kept);
                let (new_user, new_keys, new_held) = as_warpgate_has_it().await;
                let renoted = store.warpgate_users().unwrap();
                assert_ne!(new_user.id, user.id);
                assert_eq!(renoted[0].id, Some(uuid::Uuid::from(new_user.id)));
                assert_ne!(renoted[0].mark, noted[0].mark);
                assert!(has_mark(&new_user.description, renoted[0].mark));
                assert!(new_keys[0].is(&keys.line(name.as_str()).unwrap()));
                assert_eq!(new_held, [("trial-hosts".to_owned(), None)]);
                // Removed again, with nothing to have it: it is no longer noted.
                let (status, json) = call("DELETE", &format!("/users/{}", new_user.id), None);
                assert_eq!(status, 204, "{json}");
                let over = round(&sync, &store, &keys, &holding(&[])).await;
                assert_eq!(one(over).unwrap(), Outcome::Forgotten);
                assert_eq!(store.warpgate_users().unwrap(), []);

                // A user ProxyBox made and did not get to note, which an administrator
                // has called otherwise since: it is known among Warpgate's users by the
                // mark it was made with, noted, and put back under its name. No other is
                // made.
                let carol: mondenkind_core::Principal = "user:carol".parse().unwrap();
                let mark = store
                    .begin_warpgate_user(name.as_str(), &dev, &carol, Timestamp::now())
                    .unwrap()
                    .unwrap();
                let unnoted = made(
                    call(
                        "POST",
                        "/users",
                        Some(serde_json::json!({
                            "username": "called-otherwise",
                            "description": description(&dev, &carol, mark),
                        })),
                    ),
                    "user",
                );
                let known = round(&sync, &store, &keys, &holding(&["trial-hosts"])).await;
                assert_eq!(one(known).unwrap(), kept);
                let (known, known_keys, known_held) = as_warpgate_has_it().await;
                assert_eq!(known.id.to_string(), unnoted);
                assert!(known.logs_in_by_key_alone(), "{known:?}");
                assert!(known_keys[0].is(&keys.line(name.as_str()).unwrap()));
                assert_eq!(known_held, [("trial-hosts".to_owned(), None)]);
                let renoted = store.warpgate_users().unwrap();
                assert_eq!(renoted[0].id.map(|id| id.to_string()), Some(unnoted));
                assert_eq!(sync.user_named("called-otherwise").await.unwrap(), None);

                // carol's `dev` is gone from the definitions: its user is removed at
                // Warpgate, and nothing is noted of it or held for it any more.
                let without_dev = carol_holding(&["trial-hosts"], false);
                let removed = round(&sync, &store, &keys, &without_dev).await;
                assert_eq!(one(removed).unwrap(), Outcome::Removed);
                assert_eq!(sync.user(known.id).await.unwrap(), None);
                assert_eq!(store.warpgate_users().unwrap(), []);
                assert_eq!(keys.line(name.as_str()), None);

                // The environment is there again and gets a user made anew, which an
                // administrator then gives the administrator's own role. When the
                // environment goes again, Warpgate does not have the token do anything
                // to such a user: neither remove it, nor take a role or a key from it.
                // That is said, the user stays noted, and what ProxyBox can do by itself
                // it does: it holds no key for the user any more.
                let anew = round(&sync, &store, &keys, &holding(&["trial-hosts"])).await;
                assert_eq!(one(anew).unwrap(), kept);
                let (raised, ..) = as_warpgate_has_it().await;
                assert_ne!(raised.id, known.id);
                let raising = format!("/users/{}/admin-roles/{full}", raised.id);
                let (status, json) = call("POST", &raising, None);
                assert_eq!(status, 201, "{json}");
                let stays = one(round(&sync, &store, &keys, &without_dev).await);
                assert!(
                    matches!(
                        &stays,
                        Err(Failure::NotRemoved {
                            error: mondenkind_warpgate::ApiError::Refused { status: 403, .. },
                            left: Some(_),
                        })
                    ),
                    "{stays:?}"
                );
                println!(
                    "a user Warpgate does not have removed: {}",
                    stays.unwrap_err()
                );
                let (stayed, its_keys, held) = as_warpgate_has_it().await;
                assert_eq!(stayed.id, raised.id);
                assert_eq!(its_keys.len(), 1, "{its_keys:?}");
                assert_eq!(held, [("trial-hosts".to_owned(), None)]);
                assert_eq!(keys.line(name.as_str()), None);
                assert_eq!(store.warpgate_users().unwrap().len(), 1);
                // Once the administrator has taken that role back, the user is removed.
                let (status, json) = call("DELETE", &raising, None);
                assert_eq!(status, 204, "{json}");
                let removed = round(&sync, &store, &keys, &without_dev).await;
                assert_eq!(one(removed).unwrap(), Outcome::Removed);
                assert_eq!(sync.user(raised.id).await.unwrap(), None);
                assert_eq!(store.warpgate_users().unwrap(), []);
                println!("rounds gone through at Warpgate {version}, as ProxyBox is to: ok");
            } else {
                assert!(
                    matches!(&first, Err(Halted::Unfit(Unfit::Release(found))) if *found == version),
                    "{first:?}"
                );
                // Nothing is made there, and nobody removed: the users under the prefix are
                // as their makers left them, the one under the name too.
                let under_the_name = sync.user_named(name.as_str()).await.unwrap().unwrap();
                assert_eq!(under_the_name.id.to_string(), in_the_way);
                for left in [&person, &in_the_way, &guarded, &alike] {
                    assert!(there(left).await, "{left}");
                }
                assert_eq!(store.warpgate_users().unwrap(), []);
                println!("a round at Warpgate {version}: {}", first.unwrap_err());
            }
        }

        // ProxyBox: the key it makes, and the rule that says where the key logs in.
        let scanned =
            output(Command::new("ssh-keyscan").args(["-p", &ssh_port.to_string(), "127.0.0.1"]));
        let host_keys: Vec<String> = scanned
            .1
            .lines()
            .filter(|line| !line.starts_with('#'))
            .filter_map(|line| {
                let mut words = line.split_whitespace().skip(1);
                Some(format!("{} {}", words.next()?, words.next()?))
            })
            .collect();
        assert!(!host_keys.is_empty(), "{}{}", scanned.1, scanned.2);
        let definitions = crate::definitions::DefinitionsFile::parse(&format!(
            "[permission_sets.bastion]\nsecrets = [\"warpgate\"]\n\
             ssh = [{{ secret = \"warpgate\", host = \"localhost\", port = {ssh_port}, \
             host_keys = {host_keys:?}, users = [\"{username}:*\", \"{username}#*\"] }}]\n\
             [users.alice]\npermission_sets = [\"bastion\"]\n\
             [environments.dev]\nowner = \"user:alice\"\naddresses = [\"127.0.0.1/32\"]\n",
        ))
        .unwrap()
        .into_definitions()
        .unwrap();
        let policy =
            crate::state::shared_in_memory_with(definitions.policy().unwrap(), definitions);
        let secret: mondenkind_core::SecretRef = "user:alice/warpgate".parse().unwrap();
        let key = crate::ssh::generate(&secret.to_string()).unwrap();
        let (nonce, sealed) = crate::secrets::test_vault().seal(&secret, &key.value);
        crate::state::write(&policy)
            .put_owned_secret(mondenkind_store::OwnedSecret {
                owner: secret.owner.clone(),
                name: secret.name.clone(),
                spec: mondenkind_store::SecretSpec {
                    kind: mondenkind_store::SecretKind::SshKey(
                        mondenkind_store::SshKey::new(&key.public_key).unwrap(),
                    ),
                    source: mondenkind_store::SecretSource::Stored { nonce, sealed },
                    description: String::new(),
                    readable: false,
                },
                updated_at: Timestamp::now(),
                updated_by: UserId::new("alice").unwrap(),
            })
            .unwrap();
        // The key at Warpgate, given by the client to each of the two users: kept without
        // its comment, and known again as the key ProxyBox made.
        let mut keys = Vec::new();
        for holder in &users {
            assert_eq!(sync.public_keys(holder.id).await.unwrap(), []);
            let kept = sync
                .add_public_key(holder.id, "mondenkind", &key.public_key)
                .await
                .unwrap();
            assert!(kept.is(&key.public_key), "{kept:?}");
            assert_eq!(
                sync.public_keys(holder.id).await.unwrap(),
                std::slice::from_ref(&kept)
            );
            keys.push(kept);
        }
        let no_key = sync
            .add_public_key(users[0].id, "mondenkind", "nonsense")
            .await
            .unwrap_err();
        println!("what is no key, given to a user as one: {no_key}");
        assert_eq!(sync.public_keys(users[0].id).await.unwrap().len(), 1);

        // ProxyBox's API for the environment, and the watcher: the agent and the files.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = format!("http://{}", listener.local_addr().unwrap());
        let router = environment_router(state(&policy));
        tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        let cli = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/debug/mondenkind");
        let watch = Stopped(
            Command::new(&cli)
                .args(["--api", &api, "watch", "--interval", "1s", "--dir"])
                .arg(dir.join("run"))
                .env("HOME", &home)
                .stdin(Stdio::null())
                .stdout(log("watch.log"))
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let socket = at("run/ssh-agent.sock");
        let config = home.join(".config/mondenkind/ssh_config");
        for _ in 0..100 {
            if config.exists() && Path::new(&socket).exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let watch_log = || std::fs::read_to_string(dir.join("watch.log")).unwrap_or_default();
        assert!(config.exists(), "{}", watch_log());
        // `ssh` reads `~/.ssh/config` of the account, whatever HOME says: name the file.
        std::fs::write(
            dir.join("config"),
            format!("Include {}\n", config.display()),
        )
        .unwrap();
        let quiet = [
            "-o",
            "BatchMode=yes",
            "-o",
            "PreferredAuthentications=publickey",
            "-o",
            "IdentityFile=none",
            "-o",
            "ConnectTimeout=10",
        ];
        let ssh = |login: &str, command: &str| {
            output(
                Command::new("ssh")
                    .args(["-F", &at("config")])
                    .args(quiet)
                    .args([login, command])
                    .env_remove("SSH_AUTH_SOCK"),
            )
        };
        let login = format!("{}@localhost", username.login("trial-host"));
        let failed_attempts = || {
            call("GET", "/login-protection/status", None).1["failed_attempts_last_hour"].as_u64()
        };
        let in_seconds =
            |seconds: i64| Some(Timestamp::now() + jiff::SignedDuration::from_secs(seconds));

        // Without the role: ProxyBox signs, since the name is the environment's, and
        // Warpgate knows the user and lets it in nowhere. That is no login that failed, to
        // Warpgate, which took the key: it counts none, and it would have by now, a login
        // that failed being counted when its session is over, a moment after `ssh` is.
        let counted = failed_attempts();
        let nowhere = ssh(&login, "echo reached");
        assert_ne!(nowhere.1, "reached\n", "{}", watch_log());
        assert!(nowhere.2.contains("Permission denied"), "{}", nowhere.2);
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(failed_attempts(), counted, "{}", warpgate_log());
        println!("without the role: refused by Warpgate, which counts no login that failed for it");

        // With the role, for a time: in, through the agent, and to the target as Warpgate.
        for holder in [environment, others] {
            let asked = in_seconds(600);
            let held = sync.grant(holder, trial.id, asked).await.unwrap();
            assert!(held.active, "{held:?}");
            // Kept to the second, and never later than asked.
            assert!(held.expires_at <= asked, "{held:?}");
            assert!(held.expires_at > in_seconds(598), "{held:?}");
        }
        let reached = ssh(&login, "echo reached as $(id -un)");
        assert_eq!(
            reached.1,
            format!("reached as {me}\n"),
            "{}\n{}\n{}",
            reached.2,
            watch_log(),
            warpgate_log()
        );
        println!("with the role: in, with a login ProxyBox signed for the agent");

        // A login that offers Warpgate nothing it takes: under the name of a user it does
        // not have, with the one key the agent lists. Warpgate does not take the key, so
        // no signature is asked for; what it counts of a session that came to nothing
        // but that is said here. The login after this one gets in, which clears what was
        // counted against this address.
        let before = failed_attempts();
        let nobody = ssh("mk.user.zed.dev:trial-host@localhost", "echo reached");
        assert_ne!(nobody.1, "reached\n", "{}", nobody.2);
        tokio::time::sleep(Duration::from_secs(3)).await;
        println!(
            "a key offered that Warpgate does not take, and nothing else: failed attempts at Warpgate went from {before:?} to {:?}",
            failed_attempts()
        );

        // The target with a `#` in its name: asked for with a `#` between the user and it,
        // Warpgate reads the login as that user and that target.
        let hashed = username.login("trial#host");
        assert_eq!(hashed, "mk.user.alice.dev#trial#host");
        let reached = ssh(&format!("{hashed}@localhost"), "echo reached");
        assert_eq!(
            reached.1,
            "reached\n",
            "{}\n{}\n{}",
            reached.2,
            watch_log(),
            warpgate_log()
        );
        println!("a target with a `#` in its name: in as {hashed}");

        // The same key registered for another user, as a mistake would have it: Warpgate
        // would take the login, and ProxyBox does not sign one under that name.
        let before = failed_attempts();
        let refused = ssh(
            &format!("{}@localhost", stranger.login("trial-host")),
            "echo reached",
        );
        assert_ne!(refused.1, "reached\n");
        assert!(
            refused.2.contains("agent refused operation"),
            "{}",
            refused.2
        );
        assert!(
            watch_log().contains("does not log in as"),
            "{}",
            watch_log()
        );
        tokio::time::sleep(Duration::from_secs(3)).await;
        println!(
            "another user's name with the same key: not signed; failed attempts at Warpgate went from {before:?} to {:?}",
            failed_attempts()
        );

        // The `#` target again, asked for with a `:` after the user: Warpgate reads that as
        // the user `mk.user.alice.dev:trial`, whom it does not know. The rule here lets the
        // name through, as a pattern does; reading the login as Warpgate does would not.
        let misread = format!("{username}:trial#host");
        assert_eq!(username.target_of(&misread), None);
        let refused = ssh(&format!("{misread}@localhost"), "echo reached");
        assert_ne!(refused.1, "reached\n", "{}", refused.2);
        assert!(refused.2.contains("Permission denied"), "{}", refused.2);
        println!("the same target asked for as {misread}: refused by Warpgate");

        // A session that is open when its role ends, by running out and by being taken
        // away: what Warpgate does with it, and that a new login is refused either way.
        let open_sessions = || -> Vec<String> {
            call(
                "GET",
                &format!("/sessions?username={username}&active_only=true"),
                None,
            )
            .1["items"]
                .as_array()
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|session| session["id"].as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default()
        };
        // A session that stays open until something ends it.
        let hold = || {
            Stopped(
                Command::new("ssh")
                    .args(["-F", &at("config")])
                    .args(quiet)
                    .args([login.as_str(), "sleep 120"])
                    .env_remove("SSH_AUTH_SOCK")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .unwrap(),
            )
        };
        for way in ["runs out", "is taken away"] {
            // Given again after it has ended, the role is in force again.
            let held_again = sync
                .grant(environment, trial.id, in_seconds(600))
                .await
                .unwrap();
            assert!(held_again.active, "{held_again:?}");
            let mut held = hold();
            let mut open = Vec::new();
            for _ in 0..50 {
                open = open_sessions();
                if !open.is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            assert_eq!(open.len(), 1, "{}\n{}", watch_log(), warpgate_log());
            match way {
                // An end set on a role that is in force: Warpgate leaves such a role as it
                // is when asked to give it, and the client sets the end after.
                "runs out" => {
                    let ending = sync
                        .grant(environment, trial.id, in_seconds(3))
                        .await
                        .unwrap();
                    assert!(ending.expires_at <= in_seconds(3), "{ending:?}");
                }
                _ => sync.revoke(environment, trial.id).await.unwrap(),
            }
            // Past the end, and past the rounds in which Warpgate looks for such sessions.
            tokio::time::sleep(Duration::from_secs(12)).await;
            let ended = held.0.try_wait().unwrap().is_some();
            println!(
                "the role {way} with a session open: Warpgate {}",
                if ended {
                    "ended the session"
                } else {
                    "left the session open"
                }
            );
            assert_eq!(
                ended,
                version.ends_sessions_with_their_role(),
                "Warpgate {version} is known to do otherwise"
            );
            let again = ssh(&login, "echo reached");
            assert_ne!(again.1, "reached\n");
            assert!(again.2.contains("Permission denied"), "{}", again.2);
            println!("the role {way}: a new login is refused by Warpgate");
            if !ended {
                for session in &open {
                    let (status, json) = call("POST", &format!("/sessions/{session}/close"), None);
                    assert_eq!(status, 201, "{json}");
                }
                for _ in 0..50 {
                    if held.0.try_wait().unwrap().is_some() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                assert!(held.0.try_wait().unwrap().is_some(), "{}", warpgate_log());
                println!("the role {way}: the session ends when closed over the admin API");
            }
        }

        // Two roles that reach the same target: with one of them taken away the session
        // stays and a new login is let in, and the session ends with the last of them,
        // where Warpgate ends sessions at all.
        for role in [trial.id, too.id] {
            sync.grant(environment, role, in_seconds(600))
                .await
                .unwrap();
        }
        let mut held = hold();
        for _ in 0..50 {
            if !open_sessions().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert_eq!(open_sessions().len(), 1, "{}", warpgate_log());
        sync.revoke(environment, trial.id).await.unwrap();
        tokio::time::sleep(Duration::from_secs(8)).await;
        assert!(
            held.0.try_wait().unwrap().is_none(),
            "Warpgate {version} ended a session that another role still lets in"
        );
        let reached = ssh(&login, "echo reached");
        assert_eq!(reached.1, "reached\n", "{}", reached.2);
        sync.revoke(environment, too.id).await.unwrap();
        tokio::time::sleep(Duration::from_secs(8)).await;
        let ended = held.0.try_wait().unwrap().is_some();
        assert_eq!(
            ended,
            version.ends_sessions_with_their_role(),
            "Warpgate {version} is known to do otherwise"
        );
        println!(
            "two roles to one target: the session stays while one is left, and with none Warpgate {}",
            if ended { "ended it" } else { "left it open" }
        );
        // Whatever Warpgate did with it, no session is open before the next is.
        drop(held);
        for _ in 0..50 {
            if open_sessions().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert_eq!(open_sessions(), Vec::<String>::new(), "{}", warpgate_log());

        // The key taken away while the role holds: no new login, and a session that is open
        // then stays open. Taking the role away is what ends sessions.
        let asked = in_seconds(600);
        let held_again = sync.grant(environment, trial.id, asked).await.unwrap();
        assert!(held_again.active, "{held_again:?}");
        // As the trial has left it, the user is what the synchronisation would have it be,
        // by what Warpgate says of it now: under its name, let in by a key alone, with the
        // one key, and holding the one role until the end asked for, to the second. What
        // it held before and holds no longer is listed too, and is nothing to take.
        {
            use crate::warpgate_plan::{AsIs, Take, ToBe, settle, strip};
            let user = sync.user_named(username.as_str()).await.unwrap().unwrap();
            let kept_keys = sync.public_keys(environment).await.unwrap();
            let given = sync.roles_of(environment).await.unwrap();
            assert!(
                given.iter().filter(|held| !held.active).count() >= 2,
                "{given:?}"
            );
            let as_is = AsIs {
                user: Some(&user),
                keys: &kept_keys,
                held: &given,
            };
            let to_hold: std::collections::BTreeMap<_, _> = [(
                mondenkind_core::WarpgateRole::new("trial-hosts").unwrap(),
                asked,
            )]
            .into();
            let plan = settle(
                &ToBe {
                    name: &username,
                    roles: &to_hold,
                    key: Some(&key.public_key),
                },
                &as_is,
                &sync.roles().await.unwrap(),
            );
            assert!(plan.nothing_to_do() && plan.missing.is_empty(), "{plan:?}");
            // And were it to hold nothing, that role and that key are what there is to take.
            assert_eq!(
                strip(&as_is),
                [
                    Take::Role {
                        role: trial.id,
                        name: "trial-hosts".to_owned(),
                    },
                    Take::Key {
                        key: keys[0].id,
                        label: "mondenkind".to_owned(),
                    },
                ]
            );
        }
        let mut held = hold();
        for _ in 0..50 {
            if !open_sessions().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert_eq!(open_sessions().len(), 1, "{}", warpgate_log());
        sync.remove_public_key(users[0].id, keys[0].id)
            .await
            .unwrap();
        assert_eq!(sync.public_keys(users[0].id).await.unwrap(), []);
        let locked_out = ssh(&login, "echo reached");
        assert_ne!(locked_out.1, "reached\n");
        assert!(
            locked_out.2.contains("Permission denied"),
            "{}",
            locked_out.2
        );
        // Past the rounds in which Warpgate looks for sessions to end.
        tokio::time::sleep(Duration::from_secs(8)).await;
        assert!(
            held.0.try_wait().unwrap().is_none(),
            "Warpgate {version} ended a session when its key was taken away"
        );
        println!(
            "the key taken away with a session open: a new login is refused, the session stays"
        );
        drop(held);

        // What Warpgate kept: the sessions under the environment's user, and their recordings.
        let (status, sessions) = call("GET", &format!("/sessions?username={username}"), None);
        assert_eq!(status, 200, "{sessions}");
        let mut recordings = 0;
        for session in sessions["items"].as_array().unwrap() {
            let id = session["id"].as_str().unwrap();
            let (_, recorded) = call("GET", &format!("/sessions/{id}/recordings"), None);
            let kinds: Vec<&str> = recorded
                .as_array()
                .map(|all| all.iter().filter_map(|one| one["kind"].as_str()).collect())
                .unwrap_or_default();
            recordings += kinds.len();
            println!(
                "session of {} from {} to {}: recorded {kinds:?}",
                session["username"],
                session["remote_address"],
                session["target_sessions"][0]["target"]["name"],
            );
        }
        assert!(recordings > 0, "{sessions}");
        println!("{}", watch_log());
        drop(watch);

        // Warpgate counts the logins that failed against the address they came from, and
        // blocks an address that has too many. Everything here comes from one address, and
        // what failed above is not to count against what follows: an administrator has
        // Warpgate forget what it counted, and whether it had come to a block is said.
        let blocked = || {
            let (_, blocked) = call("GET", "/login-protection/blocked-ips", None);
            blocked.as_array().map_or(0, Vec::len)
        };
        let forget_failed_logins = || {
            call(
                "DELETE",
                "/login-protection/blocked-ips",
                Some(serde_json::json!({ "ip": "127.0.0.1" })),
            )
        };
        println!(
            "after the logins above, failed ones counted in the last hour: {:?}; addresses Warpgate blocks: {}",
            failed_attempts(),
            blocked()
        );
        let (status, json) = forget_failed_logins();
        println!("an administrator has Warpgate forget them: {status} {json}");

        // The whole of it, as ProxyBox has it when it runs: a keeper of the users, the API
        // for the environments holding the keeper's keys, the CLI's watcher and agent, and
        // OpenSSH. dave's `dev` holds a role at Warpgate by a permission set and has no
        // secret at all: what it logs in with is the key ProxyBox made for its user and
        // holds in memory. Where Warpgate is none to keep users at, there is no such user
        // and no key.
        {
            use crate::warpgate_login::{Bastion, Logins};
            use crate::warpgate_names::UserPrefix;
            use crate::warpgate_sync::{Halted, Keeper, Outcome, Report};

            // Under a prefix of its own: a keeper removes every user under its prefix that
            // it did not make, and the users above are not its own.
            let prefix = UserPrefix::new("own").unwrap();
            let name = prefix
                .username(&"user:dave".parse().unwrap(), &dev)
                .unwrap();
            assert_eq!(name.as_str(), "own.user.dave.dev");
            // dave's `dev`, dave holding those sets: `hosts` gives the role that reaches
            // the targets, `more` one besides, and `lost` one that Warpgate has none
            // called as.
            let holding = |sets: &str| {
                crate::definitions::DefinitionsFile::parse(&format!(
                    "[permission_sets.hosts]\nwarpgate = [\"trial-hosts\"]\n\
                     [permission_sets.more]\nwarpgate = [\"trial-hosts-too\"]\n\
                     [permission_sets.lost]\nwarpgate = [\"trial-nowhere\"]\n\
                     [users.dave]\npermission_sets = [{sets}]\n\
                     [environments.dev]\nowner = \"user:dave\"\naddresses = [\"127.0.0.1/32\"]\n"
                ))
                .unwrap()
                .into_definitions()
                .unwrap()
            };
            let hosts = holding("\"hosts\"");
            let policy = crate::state::shared_in_memory_with(hosts.policy().unwrap(), hosts);
            let replace = |definitions| {
                crate::state::write(&policy)
                    .replace_definitions(definitions, mondenkind_store::Via::AdminApi, None)
                    .unwrap()
            };
            let mut keeper = Keeper::new(
                address.clone(),
                client(&limited),
                policy.clone(),
                prefix.clone(),
            );
            let bastion = Bastion::new("localhost", ssh_port, &host_keys, false).unwrap();
            // The policy is told where the bastion is, as `run` tells it from the
            // configuration: an environment that holds a role may connect to it there.
            crate::state::write(&policy).set_bastion(Some(bastion.address()));
            let logins = Logins::new(bastion, prefix, keeper.keys());

            // The way there, as ProxyBox has it for an environment's raw TCP: its proxy,
            // which decides by that policy. Its resolver answers the bastion's name with a
            // public address, as ProxyBox reaches hosts, and what stands at that address
            // here is this machine.
            struct ThisMachine;
            impl crate::http::Dial for ThisMachine {
                async fn dial(
                    &self,
                    address: SocketAddr,
                ) -> std::io::Result<tokio::net::TcpStream> {
                    let here = (std::net::Ipv4Addr::LOCALHOST, address.port());
                    tokio::net::TcpStream::connect(here).await
                }
            }
            let relay_at = {
                use crate::resolve::tests::{FakeResolver, a, answer};
                let public = std::net::Ipv4Addr::new(93, 184, 216, 34);
                let resolver = FakeResolver::new([(
                    hickory_proto::rr::RecordType::A,
                    Ok(answer(vec![a("localhost.", public)])),
                )]);
                let handler = crate::http::PolicyConnectHandler::with_dial(
                    policy.clone(),
                    resolver,
                    ThisMachine,
                );
                let relay = mondenkind_http::HttpProxy::new(
                    handler,
                    mondenkind_http::upstream_tls_config().unwrap(),
                );
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let relay_at = listener.local_addr().unwrap().to_string();
                tokio::spawn(async move { relay.serve(listener).await });
                relay_at
            };
            // What the relay makes of a connection from the environment to a port of the
            // bastion's host: what the server there says first where it is let through,
            // and what the relay answers where it is not.
            let through_the_relay = |port: u16| {
                let (_, greeting, refusal) = output(Command::new("nc").args([
                    "-X",
                    "connect",
                    "-x",
                    &relay_at,
                    "-w",
                    "3",
                    "localhost",
                    &port.to_string(),
                ]));
                (greeting, refusal)
            };

            // The API for that environment, and a watcher of its own beside it.
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let api = format!("http://{}", listener.local_addr().unwrap());
            let router = environment_router(ApiState {
                warpgate: Some(std::sync::Arc::new(logins)),
                ..state(&policy)
            });
            tokio::spawn(async move {
                axum::serve(
                    listener,
                    router.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .await
                .unwrap();
            });
            let home = dir.join("home-own");
            std::fs::create_dir_all(&home).unwrap();
            let watch = Stopped(
                Command::new(&cli)
                    .args(["--api", &api, "watch", "--interval", "1s", "--dir"])
                    .arg(dir.join("run-own"))
                    .env("HOME", &home)
                    .stdin(Stdio::null())
                    .stdout(log("watch-own.log"))
                    .stderr(Stdio::null())
                    .spawn()
                    .unwrap(),
            );
            let watch_log =
                || std::fs::read_to_string(dir.join("watch-own.log")).unwrap_or_default();
            let written = home.join(".config/mondenkind/ssh_config");
            std::fs::write(
                dir.join("config-own"),
                format!("Include {}\n", written.display()),
            )
            .unwrap();
            // Whether the watcher has Warpgate in the file it keeps for `ssh`, as a server
            // to log in to: waited for, since the watcher looks once a second. Where it
            // has, the bastion is known by the host keys the configuration lists and
            // reached on its port, and nothing is tried there but a key the agent has.
            let written_has_warpgate = |there: bool| {
                let written = &written;
                async move {
                    for _ in 0..100 {
                        let text = std::fs::read_to_string(written).unwrap_or_default();
                        let blocks = &mut text.split("\nHost ");
                        let block = blocks.find_map(|block| block.strip_prefix("localhost\n"));
                        if !text.is_empty() && block.is_some() == there {
                            for said in [
                                "  StrictHostKeyChecking yes\n".to_owned(),
                                "  IdentityFile none\n".to_owned(),
                                "  PreferredAuthentications publickey\n".to_owned(),
                                format!("  Port {ssh_port}\n"),
                            ] {
                                assert!(block.is_none_or(|block| block.contains(&said)), "{text}");
                            }
                            return true;
                        }
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                    false
                }
            };
            let ssh = |login: &str, command: &str| {
                output(
                    Command::new("ssh")
                        .args(["-F", &at("config-own")])
                        .args(quiet)
                        .args([login, command])
                        .env_remove("SSH_AUTH_SOCK"),
                )
            };
            // The keys the environment is told of, as the CLI asks for them.
            let listed = || {
                let (ok, out, err) =
                    output(Command::new(&cli).args(["--api", &api, "--json", "ssh"]));
                assert!(ok, "{err}");
                serde_json::from_str::<serde_json::Value>(&out).unwrap_or_else(|_| panic!("{out}"))
            };
            let none = serde_json::json!([]);
            let login = format!("{}@localhost", name.login("trial-host"));
            // What the environment is told it has at the bastion, as the CLI asks for it.
            let told_whole = || {
                let asked = ["--api", &api, "--json", "ssh", "warpgate"];
                let (ok, out, err) = output(Command::new(&cli).args(asked));
                assert!(ok, "{err}");
                let told: serde_json::Value =
                    serde_json::from_str(&out).unwrap_or_else(|_| panic!("{out}"));
                assert_eq!(told["user"], name.as_str(), "{told}");
                assert_eq!(told["host"], "localhost", "{told}");
                assert_eq!(told["port"], ssh_port, "{told}");
                assert_eq!(told["host_keys"], serde_json::json!(host_keys), "{told}");
                told
            };
            // Why no login is signed for it, where it is told so.
            let problem = || told_whole()["problem"].as_str().map(str::to_owned);
            // Of that: the roles it holds, the key its logins are signed with where there
            // is one, and whether it is told why there is none.
            let told = || {
                let told = told_whole();
                let roles: Vec<String> = told["roles"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|role| role["role"].as_str().unwrap().to_owned())
                    .collect();
                let key = told["public_key"].as_str().map(str::to_owned);
                (roles, key, told["problem"].is_string())
            };
            let hosts_alone = vec!["trial-hosts".to_owned()];

            // Before a round has come to the user, ProxyBox holds no key for it, and the
            // environment is told of none: it is told what it holds at the bastion, and
            // that no login is signed yet.
            assert_eq!(listed(), none);
            assert_eq!(told(), (hosts_alone.clone(), None, true));
            let not_yet = "ProxyBox has yet to see to it that the user holds at Warpgate";
            assert!(problem().unwrap().contains(not_yet), "{:?}", problem());
            // The bastion is in the file the watcher keeps for `ssh` all the same, for the
            // role the environment holds, and known by its host keys.
            assert!(written_has_warpgate(true).await, "{}", watch_log());
            // `ssh` as the environment runs it, led by that file and by nothing a test
            // adds, and apart from any terminal, so that nothing can be asked of anybody.
            let led = |more: &[&str]| {
                output(
                    Command::new("setsid")
                        .args(["--wait", "ssh", "-F", &at("config-own")])
                        .args(["-o", "ConnectTimeout=10"])
                        .args(more)
                        .args([login.as_str(), "true"])
                        .env_remove("SSH_AUTH_SOCK"),
                )
            };
            let denied = |came: (bool, String, String)| {
                let (ok, _, said) = came;
                assert!(
                    !ok && said.contains("Permission denied (publickey"),
                    "{said}\n{}",
                    watch_log()
                );
            };
            // Without a key to log in with: denied by a server it knows, having offered it
            // no key and tried nothing else, which is no login that failed, to Warpgate.
            // Warpgate counts one when its session is over, a moment after `ssh` is.
            let counted = failed_attempts();
            denied(led(&[]));
            tokio::time::sleep(Duration::from_secs(2)).await;
            assert_eq!(failed_attempts(), counted, "{}", warpgate_log());
            println!(
                "holding a role and no key yet: `ssh`, led by the watcher's file alone, is denied by a bastion it knows, offers it no key, and Warpgate counts no login that failed"
            );
            // The way to the bastion is the policy's to say, and the policy gives the
            // environment a role: ProxyBox's relay lets it through to where the bastion
            // takes logins before any round has made its user, and whether or not this
            // Warpgate is one to keep users at. And to no other port of that host, the
            // target's own `sshd` being on it.
            let (greeting, refusal) = through_the_relay(ssh_port);
            assert!(greeting.starts_with("SSH-2.0"), "{greeting}{refusal}");
            let (greeting, refusal) = through_the_relay(target_port);
            assert!(
                greeting.is_empty() && refusal.contains("403"),
                "{greeting}{refusal}"
            );
            println!(
                "through ProxyBox's relay, holding a role: let through to the bastion's port, and not to another port of its host"
            );

            let first = keeper.round(Timestamp::now()).await;
            if version.ends_sessions_with_their_role() && version.guards_administrators() {
                let came_to = |round: Result<Report, Halted>| {
                    let mut report = round.unwrap();
                    assert_eq!(report.users.len(), 1, "{report:?}");
                    report.users.remove(0).came_to.unwrap()
                };
                let kept = Outcome::Kept {
                    missing: Vec::new(),
                };
                assert_eq!(came_to(first), kept);

                // The user is made and kept, and its key is listed: the one Warpgate has
                // for it, logging in at Warpgate under the user's name.
                let user = sync.user_named(name.as_str()).await.unwrap().unwrap();
                let at_warpgate = sync.public_keys(user.id).await.unwrap();
                assert_eq!(at_warpgate.len(), 1, "{at_warpgate:?}");
                let keys = listed();
                assert_eq!(keys.as_array().unwrap().len(), 1, "{keys}");
                assert_eq!(keys[0]["secret"], format!("warpgate:{name}"));
                let line = keys[0]["public_key"].as_str().unwrap().to_owned();
                assert!(at_warpgate[0].is(&line), "{keys}");
                assert_eq!(
                    keys[0]["targets"],
                    serde_json::json!([{
                        "host": "localhost",
                        "port": ssh_port,
                        "host_keys": host_keys,
                        "users": [format!("{name}:*")],
                        "source": "warpgate",
                    }])
                );
                // And it is told so of the bastion: the role, that key, and no problem.
                assert_eq!(told(), (hosts_alone.clone(), Some(line.clone()), false));
                // With the targets the role reaches, as the round read them at Warpgate
                // when it had come to the user: each with the name to log in under.
                let reached_by_hosts = serde_json::json!([
                    { "name": "trial#host", "login": format!("{name}#trial#host") },
                    { "name": "trial-host", "login": format!("{name}:trial-host") },
                ]);
                assert_eq!(
                    told_whole()["roles"],
                    serde_json::json!([{ "role": "trial-hosts", "targets": reached_by_hosts }])
                );
                // What the CLI says of the bastion to an account whose home is `home`.
                let shown_at = |home: &Path, asked: &[&str]| {
                    let asking = &mut Command::new(&cli);
                    let (_, shown, _) =
                        output(asking.args(["--api", &api]).args(asked).env("HOME", home));
                    shown
                };
                let shown = shown_at(&dir.join("home-without-a-watcher"), &["ssh"]);
                assert!(
                    shown.contains(&format!("warpgate at localhost:{ssh_port}\n"))
                        && shown.contains(&format!("'{name}:<target>'@localhost\n"))
                        && shown.contains(&format!("  key     {line}\n")),
                    "{shown}"
                );
                // The command it prints for a target is under the target's login, where
                // no watcher keeps the files of the account that asks: the login this
                // trial makes.
                let under_its_login = |target: &str| {
                    format!(
                        "  target  {target}: ssh -p {ssh_port} '{}'@localhost  (by \"trial-hosts\")\n",
                        name.login(target)
                    )
                };
                assert!(
                    shown.contains(&under_its_login("trial-host"))
                        && shown.contains(&under_its_login("trial#host")),
                    "{shown}"
                );

                // In, through the agent, with a login ProxyBox signed with that key.
                assert!(written_has_warpgate(true).await, "{}", watch_log());
                let before = failed_attempts();
                let reached = ssh(&login, "echo reached as $(id -un)");
                assert_eq!(
                    reached.1,
                    format!("reached as {me}\n"),
                    "{}\n{}\n{}",
                    reached.2,
                    watch_log(),
                    warpgate_log()
                );
                let (status, sessions) = call("GET", &format!("/sessions?username={name}"), None);
                assert_eq!(status, 200, "{sessions}");
                let under_the_name = sessions["items"].as_array().map_or(0, Vec::len);
                assert_eq!(under_the_name, 1, "{sessions}");
                println!(
                    "with the key ProxyBox holds in memory: in as {login}; failed attempts at Warpgate went from {before:?} to {:?}",
                    failed_attempts()
                );
                // In as well where `ssh` is led by the watcher's file and nothing else.
                let (in_by_the_file, _, said) = led(&[]);
                assert!(in_by_the_file, "{said}\n{}", watch_log());
                // And in by the name the watcher's file has for the target, once the
                // watcher has looked: under it stand the bastion and the login. The other
                // target, with a `#` in what it is called, has no name there.
                let under_the_name = format!(
                    "  HostName localhost\n  Port {ssh_port}\n  User \"{}\"\n",
                    name.login("trial-host")
                );
                let mut names = String::new();
                for _ in 0..100 {
                    names = std::fs::read_to_string(&written).unwrap_or_default();
                    if names.contains("\nHost trial-host.warpgate\n") {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                let blocks = &mut names.split("\nHost ");
                let block = blocks.find_map(|block| block.strip_prefix("trial-host.warpgate\n"));
                assert!(
                    block.is_some_and(|block| block.ends_with(&under_the_name)),
                    "{names}\n{}",
                    watch_log()
                );
                assert_eq!(names.matches(".warpgate\n").count(), 1, "{names}");
                // To the account the watcher keeps the files of, the CLI says that target
                // by its name from then on, and the other under its login as before; and
                // `mondenkind ssh warpgate` says the same of the bastion, by itself.
                let by_its_name =
                    "  target  trial-host: ssh trial-host.warpgate  (by \"trial-hosts\")\n";
                let shown = shown_at(&home, &["ssh"]);
                assert!(
                    shown.contains(by_its_name) && shown.contains(&under_its_login("trial#host")),
                    "{shown}"
                );
                println!("what `mondenkind ssh` says of the bastion:\n{shown}");
                let alone = shown_at(&home, &["ssh", "warpgate"]);
                assert!(
                    alone.contains(by_its_name) && shown.ends_with(&alone),
                    "{alone}\n{shown}"
                );
                let by_the_name = |program: &str, rest: &[&str]| {
                    output(
                        Command::new("setsid")
                            .args(["--wait", program, "-F", &at("config-own")])
                            .args(["-o", "ConnectTimeout=10"])
                            .args(rest)
                            .env_remove("SSH_AUTH_SOCK"),
                    )
                };
                let reached =
                    by_the_name("ssh", &["trial-host.warpgate", "echo reached as $(id -un)"]);
                assert_eq!(
                    reached.1,
                    format!("reached as {me}\n"),
                    "{}\n{}\n{}",
                    reached.2,
                    watch_log(),
                    warpgate_log()
                );
                // `scp` takes the name as it takes a host's, where it would part the login
                // at its `:`.
                std::fs::write(dir.join("carried"), "carried by the name\n").unwrap();
                let there = format!("trial-host.warpgate:{}", at("carried-over"));
                let carried = by_the_name("scp", &[&at("carried"), &there]);
                assert!(
                    carried.0,
                    "{}\n{}\n{}",
                    carried.2,
                    watch_log(),
                    warpgate_log()
                );
                assert_eq!(
                    std::fs::read_to_string(dir.join("carried-over")).unwrap(),
                    "carried by the name\n"
                );
                println!(
                    "by the name the watcher's file has for the target: `ssh trial-host.warpgate` is in, and `scp` carries a file there"
                );
                // The agent tells a client of the keys that log in to the server the
                // client says it is with, and OpenSSH says which before it asks for the
                // keys. An `ssh` that is with the bastion is told of the key for the
                // bastion; one that is with another server, here the target's own `sshd`,
                // is told of none, and so offers that server none.
                let own_agent = format!("IdentityAgent={}", at("run-own/ssh-agent.sock"));
                let agent_told = |port: u16, login: &str| {
                    let (_, _, said) = output(
                        Command::new("ssh")
                            .args(["-v", "-F", "/dev/null", "-p", &port.to_string()])
                            .args(["-o", &own_agent])
                            .args(quiet)
                            .args(["-o", "StrictHostKeyChecking=no"])
                            .args(["-o", "UserKnownHostsFile=/dev/null"])
                            .args([login, "true"])
                            .env_remove("SSH_AUTH_SOCK"),
                    );
                    assert!(said.contains("bound agent to hostkey"), "{said}");
                    said
                };
                let at_the_bastion = agent_told(ssh_port, &login);
                assert!(
                    at_the_bastion.contains("agent returned 1 keys"),
                    "{at_the_bastion}"
                );
                let elsewhere = agent_told(target_port, &format!("{me}@localhost"));
                assert!(
                    elsewhere.contains("agent contains no identities")
                        || elsewhere.contains("agent returned 0 keys"),
                    "{elsewhere}"
                );
                assert!(elsewhere.contains("Permission denied"), "{elsewhere}");
                println!(
                    "the agent, asked by an `ssh` that is with the bastion: told of its key; by one that is with another server: told of none"
                );
                // The same login with the connection led through ProxyBox's relay, as an
                // environment's is: the whole way, by the role alone.
                let by_the_relay = format!("ProxyCommand=nc -X connect -x {relay_at} %h %p");
                let reached = output(
                    Command::new("ssh")
                        .args(["-F", &at("config-own")])
                        .args(quiet)
                        .args(["-o", &by_the_relay])
                        .args([login.as_str(), "echo reached"])
                        .env_remove("SSH_AUTH_SOCK"),
                );
                assert_eq!(
                    reached.1,
                    "reached\n",
                    "{}\n{}\n{}",
                    reached.2,
                    watch_log(),
                    warpgate_log()
                );
                println!("the same login through ProxyBox's relay: in");

                // The same key given to another user at Warpgate, as a mistake would have
                // it, and that user let in to the target: Warpgate would take the login,
                // and ProxyBox signs none under that name.
                let other = made(
                    call(
                        "POST",
                        "/users",
                        Some(serde_json::json!({ "username": "ownx.user.erin.dev" })),
                    ),
                    "user",
                );
                let (status, json) = call(
                    "POST",
                    &format!("/users/{other}/credentials/public-keys"),
                    Some(serde_json::json!({ "label": "by mistake", "openssh_public_key": line })),
                );
                assert_eq!(status, 201, "{json}");
                let (status, json) = call(
                    "POST",
                    &format!("/users/{other}/roles/{role}"),
                    Some(serde_json::json!({ "expires_at": null })),
                );
                assert_eq!(status, 201, "{json}");
                let refused = ssh("ownx.user.erin.dev:trial-host@localhost", "echo reached");
                assert_ne!(refused.1, "reached\n");
                assert!(
                    refused.2.contains("agent refused operation"),
                    "{}",
                    refused.2
                );
                assert!(
                    watch_log().contains("does not log in as"),
                    "{}",
                    watch_log()
                );
                println!("the same key under another user's name: not signed");
                // The environment's log has why, and what to do about it: under the name
                // of its key at the bastion, as something that was refused. The login
                // that was signed is there as well.
                let (ok, logged, err) =
                    output(Command::new(&cli).args(["--api", &api, "--json", "env-log"]));
                assert!(ok, "{err}");
                let logged: serde_json::Value = serde_json::from_str(&logged).unwrap();
                let over_ssh = |outcome: &str| {
                    let entries = logged.as_array().unwrap().iter();
                    entries
                        .filter(|entry| entry["what"] == "ssh" && entry["outcome"] == outcome)
                        .collect::<Vec<_>>()
                };
                let not_signed = over_ssh("refused");
                assert_eq!(not_signed.len(), 1, "{logged}");
                assert_eq!(not_signed[0]["target"], format!("warpgate:{name}"));
                assert_eq!(not_signed[0]["reason"], "SSH login not signed");
                let why = not_signed[0]["example"].as_str().unwrap();
                assert!(why.contains("does not log in as"), "{logged}");
                let to_do = not_signed[0]["advice"].as_str().unwrap();
                assert!(to_do.contains("own user"), "{logged}");
                assert_eq!(over_ssh("allowed").len(), 1, "{logged}");
                let (_, shown, _) =
                    output(Command::new(&cli).args(["--api", &api, "env-log", "--since", "5m"]));
                let of_ssh: Vec<&str> = shown
                    .split_inclusive('\n')
                    .skip_while(|line| !line.contains("refused  ssh"))
                    .take(3)
                    .collect();
                println!("what `mondenkind env-log` says of it:\n{}", of_ssh.concat());

                // The policy gives the environment a role besides, and no round has come
                // to its user yet: Warpgate does not hold what the environment is to hold,
                // and the key is not listed. The round after makes it so, with the same
                // key, and the environment is in again.
                replace(holding("\"hosts\", \"more\""));
                let both = vec!["trial-hosts".to_owned(), "trial-hosts-too".to_owned()];
                assert_eq!(listed(), none);
                assert_eq!(told(), (both.clone(), None, true));
                assert!(problem().unwrap().contains(not_yet), "{:?}", problem());
                // The file is as it was, and the agent tells of no key for the bastion
                // from this moment: an `ssh` that tries now is denied, having offered
                // nothing, and Warpgate counts no login that failed.
                assert!(written_has_warpgate(true).await, "{}", watch_log());
                let counted = failed_attempts();
                denied(led(&[]));
                tokio::time::sleep(Duration::from_secs(2)).await;
                assert_eq!(failed_attempts(), counted, "{}", warpgate_log());
                assert_eq!(came_to(keeper.round(Timestamp::now()).await), kept);
                let again = listed();
                assert_eq!(again[0]["public_key"], line.as_str(), "{again}");
                assert_eq!(told(), (both, Some(line.clone()), false));
                assert!(written_has_warpgate(true).await, "{}", watch_log());
                let reached = ssh(&login, "echo reached");
                assert_eq!(
                    reached.1,
                    "reached\n",
                    "{}\n{}\n{}",
                    reached.2,
                    watch_log(),
                    warpgate_log()
                );
                println!(
                    "what the policy gives changed: no key listed until a round had come to the user, then in again"
                );

                // A set gives a role Warpgate has none called as. The user is kept without
                // it and logs in as before, and the environment is told which of its roles
                // is lacking there.
                replace(holding("\"hosts\", \"lost\""));
                let lacking = came_to(keeper.round(Timestamp::now()).await);
                assert!(
                    matches!(&lacking, Outcome::Kept { missing } if missing.len() == 1),
                    "{lacking:?}"
                );
                let whole = told_whole();
                assert_eq!(
                    whole["roles"],
                    serde_json::json!([
                        { "role": "trial-hosts", "targets": reached_by_hosts },
                        { "role": "trial-nowhere", "missing": true },
                    ]),
                    "{whole}"
                );
                assert_eq!(whole["public_key"], line.as_str(), "{whole}");
                assert_eq!(whole.get("problem"), None, "{whole}");
                assert!(written_has_warpgate(true).await, "{}", watch_log());
                let reached = ssh(&login, "echo reached");
                assert_eq!(reached.1, "reached\n", "{}\n{}", reached.2, watch_log());
                let asked = ["--api", &api, "ssh", "warpgate"];
                let (_, shown, _) = output(Command::new(&cli).args(asked));
                assert!(
                    shown.contains("\"trial-nowhere\"  (Warpgate has no role of this name"),
                    "{shown}"
                );
                println!(
                    "a role Warpgate has none called as, in `mondenkind ssh warpgate`:\n{shown}"
                );

                // No role any more: no key from that moment, and after the round none at
                // Warpgate either. With nothing to log in for, that is no problem to tell
                // of.
                replace(holding(""));
                assert_eq!(listed(), none);
                assert_eq!(told(), (Vec::new(), None, false));
                assert_eq!(
                    came_to(keeper.round(Timestamp::now()).await),
                    Outcome::Stripped
                );
                assert_eq!(listed(), none);
                assert_eq!(told(), (Vec::new(), None, false));
                assert_eq!(sync.public_keys(user.id).await.unwrap(), []);
                // Without a role the bastion is no server of the file.
                assert!(written_has_warpgate(false).await, "{}", watch_log());
                // And no way to the bastion: the relay lets nothing through to it.
                let (greeting, refusal) = through_the_relay(ssh_port);
                assert!(
                    greeting.is_empty() && refusal.contains("403"),
                    "{greeting}{refusal}"
                );
                println!(
                    "no role any more: no key to log in with, here or at Warpgate, and no way to the bastion"
                );

                // What logins that fail come to. The environments' logins reach Warpgate
                // from ProxyBox's address, as ProxyBox's own calls do. Warpgate blocks an
                // address that failed to log in too often, and from a blocked address it
                // takes no token either: ProxyBox's is refused as one it does not know,
                // and no round is gone through until the block is over or lifted. Here the
                // logins that fail offer a key of nobody's, under a name of nobody's.
                let nobodys = at("nobodys_key");
                let keyed = output(
                    Command::new("ssh-keygen")
                        .args(["-q", "-t", "ed25519", "-N", "", "-f", &nobodys]),
                );
                assert!(keyed.0, "{}", keyed.2);
                assert_eq!(blocked(), 0);
                let fail_a_login_as = |login: &str| {
                    let _ = output(
                        Command::new("ssh")
                            .args(["-F", "/dev/null", "-p", &ssh_port.to_string()])
                            .args(["-i", &nobodys, "-o", "IdentitiesOnly=yes"])
                            .args(["-o", "IdentityAgent=none", "-o", "BatchMode=yes"])
                            .args(["-o", "PreferredAuthentications=publickey"])
                            .args(["-o", "StrictHostKeyChecking=no"])
                            .args(["-o", "UserKnownHostsFile=/dev/null"])
                            .args(["-o", "ConnectTimeout=10"])
                            .args([login, "true"])
                            .env_remove("SSH_AUTH_SOCK"),
                    );
                };
                let fail_a_login = || fail_a_login_as("nobody.at.all:trial-host@localhost");
                let mut failed = 0;
                while blocked() == 0 && failed < 10 {
                    fail_a_login();
                    failed += 1;
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
                assert_eq!(blocked(), 1, "after {failed} logins that failed");
                // A login from a blocked address is refused, and Warpgate counts it all the
                // same: with it the block begins anew, and for longer. So a block lasts for
                // as long as logins go on being tried from the address.
                let block = || {
                    let (_, blocked) = call("GET", "/login-protection/blocked-ips", None);
                    let until = blocked[0]["expires_at"].as_str().unwrap_or_default();
                    let until = until.parse::<Timestamp>();
                    (blocked[0]["block_count"].as_i64(), until.ok())
                };
                let (times, until) = block();
                fail_a_login();
                tokio::time::sleep(Duration::from_secs(2)).await;
                let (times_then, until_then) = block();
                assert_eq!(
                    times_then,
                    times.map(|times| times + 1),
                    "{}",
                    warpgate_log()
                );
                assert!(
                    until.is_some() && until_then > until,
                    "{until:?}, {until_then:?}"
                );
                println!(
                    "one more login failed from the blocked address: the block began anew, for longer (block {times:?} until {until:?}, then block {times_then:?} until {until_then:?})"
                );
                // dave's `dev` is given its role again meanwhile, and the round that is
                // to give it to its user is not gone through.
                replace(holding("\"hosts\""));
                let halted = keeper.round(Timestamp::now()).await;
                assert!(
                    matches!(halted, Err(Halted::Unfit(crate::warpgate::Unfit::Token))),
                    "{halted:?}"
                );
                println!(
                    "{failed} more logins failed from this address, and Warpgate blocked it; a round of ProxyBox's then: {}",
                    halted.unwrap_err()
                );
                // The environment is told why no login is signed for it: what kind of
                // thing is in the way, and whom to tell.
                assert_eq!(told(), (hosts_alone.clone(), None, true));
                assert!(written_has_warpgate(true).await, "{}", watch_log());
                let why = problem().unwrap();
                assert!(
                    why.contains("Warpgate does not take the token ProxyBox has for it")
                        && why.contains("blocked ProxyBox's address")
                        && why.contains("Tell the user"),
                    "{why}"
                );
                println!("what the environment is told meanwhile:\n  {why}");
                // An administrator lifts the block, and the rounds are gone through again:
                // the user holds its role, and has a key to log in with.
                let (status, json) = forget_failed_logins();
                assert_eq!(status, 200, "{json}");
                let lifted = keeper.round(Timestamp::now()).await;
                assert!(lifted.is_ok(), "{lifted:?}");
                let (roles, key, told_why) = told();
                assert_eq!((roles, told_why), (hosts_alone.clone(), false));
                assert!(key.is_some());
                println!("with the block lifted, the rounds are gone through again");

                // Warpgate locks a user as it blocks an address: by the logins that failed
                // under the user's name, from whatever address they came. Here they offer
                // a key of nobody's under the name of dave's user. Their address is blocked
                // on the way, which an administrator lifts; the user stays locked, and its
                // own login, which ProxyBox signs, is refused. Nothing of that is
                // ProxyBox's to see: its rounds are gone through, and the environment is
                // told of a key and of nothing in its way.
                let locked = || {
                    let (_, locked) = call("GET", "/login-protection/locked-users", None);
                    let name =
                        |one: &serde_json::Value| one["username"].as_str().map(str::to_owned);
                    let names =
                        |all: &Vec<serde_json::Value>| all.iter().filter_map(name).collect();
                    locked
                        .as_array()
                        .map(names)
                        .unwrap_or_else(Vec::<String>::new)
                };
                assert_eq!(locked(), Vec::<String>::new());
                let reached = ssh(&login, "echo reached");
                assert_eq!(reached.1, "reached\n", "{}\n{}", reached.2, watch_log());
                let mut failed = 0;
                while locked().is_empty() && failed < 15 {
                    fail_a_login_as(&login);
                    failed += 1;
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
                assert_eq!(
                    locked(),
                    [name.as_str()],
                    "after {failed} logins that failed"
                );
                let (status, json) = forget_failed_logins();
                assert_eq!(status, 200, "{json}");
                assert_eq!(blocked(), 0);
                let locked_out = ssh(&login, "echo reached");
                assert_ne!(locked_out.1, "reached\n");
                assert!(
                    locked_out.2.contains("Permission denied"),
                    "{}",
                    locked_out.2
                );
                let unhindered = keeper.round(Timestamp::now()).await;
                assert!(unhindered.is_ok(), "{unhindered:?}");
                let (_, key, told_why) = told();
                assert!(key.is_some() && !told_why);
                println!(
                    "{failed} logins failed under the name of dave's user, and Warpgate locked the user: its own login is refused, and ProxyBox knows of nothing in its way"
                );
                // An administrator unlocks the user, and it logs in again.
                let unlock = format!("/login-protection/locked-users/{}", name.as_str());
                let (status, json) = call("DELETE", &unlock, None);
                assert!((200..300).contains(&status), "{status} {json}");
                assert_eq!(locked(), Vec::<String>::new());
                let reached = ssh(&login, "echo reached");
                assert_eq!(reached.1, "reached\n", "{}\n{}", reached.2, watch_log());
                println!("unlocked by an administrator, the user logs in again");

                // With Warpgate's login protection turned off, by its parameters, logins
                // that fail block nothing: twice as many as blocked the address before,
                // and the rounds are gone through all the while.
                let (status, json) = call(
                    "PUT",
                    "/parameters",
                    Some(serde_json::json!({ "login_protection_enabled": false })),
                );
                assert!((200..300).contains(&status), "{status} {json}");
                for _ in 0..10 {
                    fail_a_login();
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
                assert_eq!(blocked(), 0);
                let unhindered = keeper.round(Timestamp::now()).await;
                assert!(unhindered.is_ok(), "{unhindered:?}");
                println!(
                    "with login protection turned off at Warpgate (`login_protection_enabled`), ten failed logins blocked nothing"
                );
            } else {
                assert!(matches!(&first, Err(Halted::Unfit(_))), "{first:?}");
                assert_eq!(sync.user_named(name.as_str()).await.unwrap(), None);
                assert_eq!(listed(), none);
                // It is told the role it holds, that no login is signed, and why: by the
                // kind of thing it is, without which release this Warpgate is.
                assert_eq!(told(), (hosts_alone, None, true));
                let why = problem().unwrap();
                assert!(
                    why.contains("its release is not one ProxyBox keeps users at")
                        && why.contains("Tell the user"),
                    "{why}"
                );
                assert!(!why.contains(&version.to_string()), "{why}");
                println!(
                    "at Warpgate {version} no user is kept, and the environment is told of no key to log in with there, and why:\n  {why}"
                );
            }
            drop(watch);
        }

        drop(sshd);
        drop(warpgate);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn secrets_are_listed_and_handed_out_with_their_reads_recorded() {
        let (policy, dir) = policy_with_secrets();
        let (status, json) = env(&policy, DEV_IP, "GET", "/v1/secrets", None).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        let names: Vec<_> = json
            .as_array()
            .unwrap()
            .iter()
            .map(|g| g["name"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(
            names,
            vec![
                "user:alice/token",
                "user:alice/missing",
                "group:data/shared",
                "group:infra/shared"
            ]
        );
        assert_eq!(json[0]["kind"], "github-token");
        assert_eq!(json[0]["source"], "set:vault");
        assert!(json[0].get("expires_at").is_none());
        let readable: Vec<_> = json
            .as_array()
            .unwrap()
            .iter()
            .map(|g| g["readable"].as_bool().unwrap())
            .collect();
        assert_eq!(readable, [true, true, false, true]);

        // A bare name resolves to the owner's secret; the value comes from the file.
        let (status, json) = env(&policy, DEV_IP, "GET", "/v1/secrets/token", None).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["name"], "user:alice/token");
        assert_eq!(json["value"], "ghp_secret");
        // A qualified name picks one of the groups' secrets.
        let (status, json) = env(
            &policy,
            DEV_IP,
            "GET",
            "/v1/secrets/group:infra%2Fshared",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["value"], "s3cret");
        // One its owner did not make readable is granted and listed, but not handed out.
        let (status, json) = env(
            &policy,
            DEV_IP,
            "GET",
            "/v1/secrets/group:data%2Fshared",
            None,
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{json}");
        assert_eq!(json["code"], "secret_not_readable");
        assert!(!json.to_string().contains("s3cret"), "{json}");
        assert!(
            read(&policy)
                .store()
                .secret_reads(&"group:data/shared".parse().unwrap())
                .unwrap()
                .is_empty()
        );
        // The bare name is ambiguous between the groups.
        let (status, json) = env(&policy, DEV_IP, "GET", "/v1/secrets/shared", None).await;
        assert_eq!(status, StatusCode::CONFLICT, "{json}");
        assert_eq!(json["code"], "ambiguous_secret");
        assert!(
            json["message"]
                .as_str()
                .unwrap()
                .contains("group:data/shared, group:infra/shared"),
            "{json}"
        );
        // Not granted, or granted but unreadable.
        let (status, json) = env(&policy, DEV_IP, "GET", "/v1/secrets/nope", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{json}");
        assert_eq!(json["code"], "unknown_secret");
        let (status, json) =
            env(&policy, DEV_IP, "GET", "/v1/secrets/user:bob%2Ftoken", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{json}");
        let (status, json) = env(&policy, DEV_IP, "GET", "/v1/secrets/missing", None).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{json}");
        assert_eq!(json["code"], "secret_unavailable");
        // Strangers see nothing.
        let (status, _) = env(&policy, STRANGER_IP, "GET", "/v1/secrets/token", None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        let reads = read(&policy)
            .store()
            .secret_reads(&"user:alice/token".parse().unwrap())
            .unwrap();
        assert_eq!(reads.len(), 1);
        assert_eq!(reads[0].0.as_str(), "dev");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_supplied_secret_is_asked_for_over_the_admin_api_when_one_wants_it() {
        let definitions = DefinitionsFile::parse(&format!(
            "[permission_sets.cloud]\nsecrets = [\"token\", \"kept\"]\n\
             [users.local]\npermission_sets = [\"cloud\"]\n\
             [users.local.secrets.token]\nsupplied = true\nreadable = true\n\
             [users.local.secrets.kept]\nfile = \"/nowhere\"\n\
             [environments.dev]\nowner = \"user:local\"\naddresses = [\"{DEV_IP}/32\"]\n"
        ))
        .unwrap()
        .into_definitions()
        .unwrap();
        let policy =
            crate::state::shared_in_memory_with(definitions.policy().unwrap(), definitions);
        let path = "/v1/supplies/user:local/token";
        // Nothing is wanted until somebody wants it.
        let (status, json) = admin(&policy, "GET", "/v1/supplies", None).await;
        assert_eq!((status, json), (StatusCode::OK, json!({"wanted": []})));

        let wanting = || {
            let policy = policy.clone();
            tokio::spawn(
                async move { env(&policy, DEV_IP, "GET", "/v1/secrets/token", None).await },
            )
        };
        let wanted = || async {
            loop {
                let (_, json) = admin(&policy, "GET", "/v1/supplies", None).await;
                if json != json!({"wanted": []}) {
                    return json;
                }
                tokio::task::yield_now().await;
            }
        };
        let asked = wanting();
        assert_eq!(wanted().await, json!({"wanted": ["user:local/token"]}));
        let failed = json!({"failed": "`gcloud auth print-access-token` failed"});
        let (status, _) = admin(&policy, "PUT", path, Some(failed)).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let (status, json) = asked.await.unwrap();
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        let message = json["message"].as_str().unwrap();
        assert!(message.contains("print-access-token` failed"), "{message}");

        let asked = wanting();
        wanted().await;
        let value = json!({"value": "ya29.token\n", "good_for": "5m"});
        let (status, _) = admin(&policy, "PUT", path, Some(value)).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let (status, json) = asked.await.unwrap();
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["value"], "ya29.token");
        assert!(json["expires_at"].is_string(), "{json}");
        // Held for the next one, which asks nobody.
        let (status, json) = wanting().await.unwrap();
        assert_eq!(
            (status, &json["value"]),
            (StatusCode::OK, &json!("ya29.token"))
        );

        // Only the secrets that are supplied take a value, and not an empty one.
        for (path, value, expected) in [
            (path, "  ", StatusCode::UNPROCESSABLE_ENTITY),
            ("/v1/supplies/user:local/kept", "x", StatusCode::NOT_FOUND),
            ("/v1/supplies/user:local/none", "x", StatusCode::NOT_FOUND),
            (
                "/v1/supplies/local/token",
                "x",
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
        ] {
            let body = json!({"value": value, "good_for": "5m"});
            let (status, json) = admin(&policy, "PUT", path, Some(body)).await;
            assert_eq!(status, expected, "{path}: {json}");
        }
    }

    #[tokio::test]
    async fn definitions_are_replaced_over_the_admin_api() {
        let policy = policy();
        let router = admin_router(state(&policy));
        let mut request = Request::builder()
            .method("PUT")
            .uri("/v1/definitions")
            .header(header::CONTENT_TYPE, "application/toml")
            .body(Body::from(
                "[permission_sets.web]\ndomains = [\"example.org\"]\n\
                 [users.carol]\npermission_sets = [\"web\"]\n\
                 [groups.ops]\n\
                 [environments.lab]\nowner = \"user:carol\"\naddresses = [\"10.9.0.0/24\"]\n",
            ))
            .unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from((Ipv4Addr::LOCALHOST, 40000))));
        let response = router.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap(),
            json!({"permission_sets": 1, "users": 1, "groups": 1, "environments": 1})
        );
        // The new environment is live; the old one is gone.
        assert!(
            read(&policy)
                .identify("10.9.0.7".parse().unwrap())
                .is_some_and(|e| e.id.as_str() == "lab")
        );
        assert!(read(&policy).identify(DEV_IP.into()).is_none());

        // An inconsistent file is refused and changes nothing.
        let mut request = Request::builder()
            .method("PUT")
            .uri("/v1/definitions")
            .body(Body::from(
                "[users.dave]\npermission_sets = [\"missing\"]\n",
            ))
            .unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from((Ipv4Addr::LOCALHOST, 40000))));
        let response = router.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let error: api::Error = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(error.code, api::ErrorCode::InvalidRequest);
        assert!(error.message.contains("missing"), "{}", error.message);
        assert!(
            read(&policy)
                .identify("10.9.0.7".parse().unwrap())
                .is_some()
        );
    }

    #[tokio::test]
    async fn a_name_that_passes_to_another_owner_takes_no_request_along() {
        let policy = policy();
        let put = |owner: &str| {
            let mut request = Request::builder()
                .method("PUT")
                .uri("/v1/definitions")
                .body(Body::from(format!(
                    "[users.alice]\n[users.bob]\n\
                     [environments.dev]\nowner = \"user:{owner}\"\naddresses = [\"{DEV_IP}/32\"]\n"
                )))
                .unwrap();
            request
                .extensions_mut()
                .insert(ConnectInfo(SocketAddr::from((Ipv4Addr::LOCALHOST, 40000))));
            admin_router(state(&policy)).oneshot(request)
        };
        let ask =
            |domain: &str| json!({"items": [{"permission": {"domain": domain}}], "reason": "docs"});
        let approve = |id: &str, by: &str| {
            let (policy, path) = (&policy, format!("/v1/requests/{id}/approve"));
            let body = json!({"by": by, "expires_in": "30m"});
            async move { admin(policy, "POST", &path, Some(body)).await }
        };
        let reaches = |domain: &str| {
            read(&policy)
                .check_domain(
                    &EnvironmentId::new("dev").unwrap(),
                    &DomainName::parse(domain).unwrap(),
                    Timestamp::now(),
                )
                .is_allowed()
        };

        // alice's `dev` asks twice, and she approves the first.
        let approved = submit(&policy, ask("example.org")).await;
        let open = submit(&policy, ask("example.net")).await;
        let (status, json) = approve(&approved, "alice").await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["owner"], "user:alice");
        assert!(reaches("example.org"));

        // The definitions change: the name and the address are an environment of bob's.
        assert_eq!(put("bob").await.unwrap().status(), StatusCode::OK);
        assert!(!reaches("example.org"));
        // It is shown none of what alice's asked.
        let (_, json) = env(&policy, DEV_IP, "GET", "/v1/requests", None).await;
        assert_eq!(json, json!([]));
        for id in [&approved, &open] {
            let path = format!("/v1/requests/{id}");
            let (status, json) = env(&policy, DEV_IP, "GET", &path, None).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{json}");
            assert_eq!(json["code"], "unknown_request");
        }
        // The operator sees them still, with whose they were; nobody decides them for bob's.
        let (status, json) = admin(&policy, "GET", &format!("/v1/requests/{open}"), None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["state"], "pending");
        assert_eq!(json["owner"], "user:alice");
        for by in ["bob", "alice"] {
            let (status, json) = approve(&open, by).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{json}");
            assert_eq!(json["code"], "not_an_approver");
            assert!(
                json["message"]
                    .as_str()
                    .unwrap()
                    .contains("was made when environment dev was user:alice's"),
                "{json}"
            );
        }
        // What bob's asks is bob's, and holds once he approves it.
        let bobs = submit(&policy, ask("example.com")).await;
        let (status, json) = approve(&bobs, "bob").await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["owner"], "user:bob");
        assert!(reaches("example.com"));
        let (_, json) = env(&policy, DEV_IP, "GET", "/v1/requests", None).await;
        assert_eq!(json.as_array().unwrap().len(), 1, "{json}");

        // Back with alice, her approval holds again and bob's does not.
        assert_eq!(put("alice").await.unwrap().status(), StatusCode::OK);
        assert!(reaches("example.org"));
        assert!(!reaches("example.com"));
        // Across a restart too: the store says under whom each was made.
        let stored = read(&policy).store().requests().unwrap();
        let owners: BTreeMap<String, String> = stored
            .iter()
            .map(|request| {
                (
                    request.id.to_string(),
                    request.owner.as_ref().unwrap().to_string(),
                )
            })
            .collect();
        assert_eq!(owners[&approved], "user:alice");
        assert_eq!(owners[&open], "user:alice");
        assert_eq!(owners[&bobs], "user:bob");
    }

    #[tokio::test]
    async fn the_groups_principals_draw_on_come_with_the_definitions() {
        let policy = policy();
        let put = |body: &'static str| {
            let mut request = Request::builder()
                .method("PUT")
                .uri("/v1/definitions")
                .body(Body::from(body))
                .unwrap();
            request
                .extensions_mut()
                .insert(ConnectInfo(SocketAddr::from((Ipv4Addr::LOCALHOST, 40000))));
            admin_router(state(&policy)).oneshot(request)
        };
        // carol draws on the group agent-a, which draws on notes; agent-a has an environment
        // of its own as well.
        let response = put(
            "[permission_sets.notes]\ndomains = [\"notes.example.org\"]\n\
             [users.carol]\nadditional_groups = [\"agent-a\"]\n\
             [groups.agent-a]\nmembers = [\"carol\"]\nadditional_groups = [\"notes\"]\n\
             [groups.notes]\npermission_sets = [\"notes\"]\n\
             [environments.lab]\nowner = \"user:carol\"\naddresses = [\"10.9.0.0/24\"]\n\
             [environments.agent]\nowner = \"group:agent-a\"\naddresses = [\"10.9.1.0/24\"]\n",
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        for (peer, groups) in [
            (Ipv4Addr::new(10, 9, 0, 7), json!(["agent-a", "notes"])),
            (Ipv4Addr::new(10, 9, 1, 7), json!(["notes"])),
        ] {
            let (status, json) = env(&policy, peer, "GET", "/v1/environment", None).await;
            assert_eq!(status, StatusCode::OK, "{json}");
            assert_eq!(json["groups"], groups, "{json}");
            assert_eq!(json["granted_sets"][0]["id"], "notes", "{json}");
            assert_eq!(json["approvers"], json!(["carol"]), "{json}");
        }
        // The store has them, for the next start.
        let stored = read(&policy).store().definitions().unwrap();
        assert_eq!(
            stored
                .additional_groups
                .iter()
                .map(|(principal, groups)| format!(
                    "{principal} -> {}",
                    groups
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(",")
                ))
                .collect::<Vec<_>>(),
            ["user:carol -> agent-a", "group:agent-a -> notes"]
        );

        // A group that draws on itself is refused, and what was applied stays.
        let response = put("[groups.a]\nadditional_groups = [\"b\"]\n\
             [groups.b]\nadditional_groups = [\"a\"]\n")
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let error: api::Error = serde_json::from_slice(&bytes).unwrap();
        assert!(
            error.message.contains("lead back to itself (a -> b -> a)"),
            "{}",
            error.message
        );
        assert!(
            read(&policy)
                .identify("10.9.1.7".parse().unwrap())
                .is_some_and(|e| e.id.as_str() == "agent")
        );
    }

    #[tokio::test]
    async fn approval_flow_over_the_admin_api() {
        let policy = policy();
        let id = submit(
            &policy,
            json!({"items": [{"set": "prod"}], "reason": "deploy"}),
        )
        .await;

        let (status, json) = admin(&policy, "GET", "/v1/requests?state=pending", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json[0]["id"], id);
        let (_, json) = admin(&policy, "GET", "/v1/requests?state=approved", None).await;
        assert_eq!(json, json!([]));

        // bob is not the approver; a 2h approval exceeds the 1h limit; 1h is fine.
        let path = format!("/v1/requests/{id}/approve");
        let (status, json) = admin(
            &policy,
            "POST",
            &path,
            Some(json!({"by": "bob", "expires_in": "1h"})),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(json["code"], "not_an_approver");
        let (status, json) = admin(
            &policy,
            "POST",
            &path,
            Some(json!({"by": "alice", "expires_in": "2h"})),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(json["code"], "approval_too_long");
        // An expiry no time can be counted to is no duration at all: it is refused as one,
        // where the answer used to be none.
        let (status, json) = admin(
            &policy,
            "POST",
            &path,
            Some(json!({"by": "alice", "expires_in": "3000000d"})),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{json}");
        assert_eq!(json["code"], "invalid_request");
        let (status, json) = admin(&policy, "POST", &path, Some(json!({"by": "alice"}))).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{json}");
        let (status, json) = admin(
            &policy,
            "POST",
            &path,
            Some(json!({"by": "alice", "expires_in": "1h"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["state"], "approved");
        assert_eq!(json["by"], "alice");
        assert!(json["expires_at"].is_string());

        // The environment sees the decision and the grant is live.
        let (_, json) = env(&policy, DEV_IP, "GET", &format!("/v1/requests/{id}"), None).await;
        assert_eq!(json["state"], "approved");
        let allowed = read(&policy)
            .check_domain(
                &EnvironmentId::new("dev").unwrap(),
                &DomainName::parse("api.prod.example.net").unwrap(),
                Timestamp::now(),
            )
            .is_allowed();
        assert!(allowed);

        // Deciding again conflicts; revoking works and ends the grant.
        let (status, json) = admin(
            &policy,
            "POST",
            &format!("/v1/requests/{id}/deny"),
            Some(json!({"by": "alice"})),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(json["code"], "not_pending");
        let (status, json) = admin(
            &policy,
            "POST",
            &format!("/v1/requests/{id}/revoke"),
            Some(json!({"by": "alice"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["state"], "revoked");
        let allowed = read(&policy)
            .check_domain(
                &EnvironmentId::new("dev").unwrap(),
                &DomainName::parse("api.prod.example.net").unwrap(),
                Timestamp::now(),
            )
            .is_allowed();
        assert!(!allowed);
    }

    #[tokio::test]
    async fn an_address_and_port_is_asked_for_and_approved_for_a_while() {
        let policy = policy();
        let item = |host: &str| json!({"permission": {"tcp": {"domain": host, "ports": ["1337"]}}});
        let allowed = || {
            read(&policy)
                .tcp_address_decision(
                    &EnvironmentId::new("dev").unwrap(),
                    Ipv4Addr::new(93, 184, 216, 34),
                    1337,
                    Timestamp::now(),
                )
                .is_allowed()
        };
        let id = submit(
            &policy,
            json!({"items": [item("93.184.216.34")], "reason": "pwn 100", "requested_for": "PT20M"}),
        )
        .await;
        assert!(!allowed());
        // The approver, and whoever asked, see the address as it was written.
        let (_, json) = env(&policy, DEV_IP, "GET", &format!("/v1/requests/{id}"), None).await;
        assert_eq!(json["items"], json!([item("93.184.216.34")]), "{json}");
        let (status, json) = admin(
            &policy,
            "POST",
            &format!("/v1/requests/{id}/approve"),
            Some(json!({"by": "alice", "expires_in": "20m"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert!(allowed());
        let (status, json) = env(
            &policy,
            DEV_IP,
            "POST",
            &format!("/v1/requests/{id}/release"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert!(!allowed());

        // What could never be reached is not put to the approver, and neither is an address
        // on a private network, which the definitions alone grant.
        for (host, why) in [
            (
                "10.0.0.7",
                "10.0.0.7 is on a private network, which only the definitions grant",
            ),
            (
                "192.168.10.5",
                "192.168.10.5 is on a private network, which only the definitions grant",
            ),
            (
                "127.0.0.1",
                "127.0.0.1 is neither a public address nor one on a private network",
            ),
            ("2606:4700::1111", "an IPv6 address cannot be granted"),
        ] {
            let (status, json) = env(
                &policy,
                DEV_IP,
                "POST",
                "/v1/requests",
                Some(json!({"items": [item(host)], "reason": "pwn 100"})),
            )
            .await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{host}: {json}");
            assert!(json.to_string().contains(why), "{host}: {json}");
        }
    }

    #[tokio::test]
    async fn denial_carries_its_reason_and_unknown_ids_are_not_found() {
        let policy = policy();
        let id = submit(
            &policy,
            json!({"items": [{"set": "prod"}], "reason": "deploy"}),
        )
        .await;

        let (status, json) = admin(
            &policy,
            "POST",
            &format!("/v1/requests/{id}/deny"),
            Some(json!({"by": "alice", "reason": "not today"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["state"], "denied");
        assert_eq!(json["denial_reason"], "not today");
        assert_eq!(json["reason"], "deploy");
        let (_, json) = env(&policy, DEV_IP, "GET", &format!("/v1/requests/{id}"), None).await;
        assert_eq!(json["denial_reason"], "not today");
        assert_eq!(json["reason"], "deploy");

        for path in ["/v1/requests/nope", "/v1/requests/Not%20An%20Id"] {
            let (status, json) = admin(&policy, "GET", path, None).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
            assert_eq!(json["code"], "unknown_request");
        }
        let (status, json) = admin(
            &policy,
            "POST",
            "/v1/requests/nope/approve",
            Some(json!({"by": "alice"})),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(json["code"], "unknown_request");
        let (status, json) = admin(
            &policy,
            "POST",
            &format!("/v1/requests/{id}/revoke"),
            Some(json!({"by": "Alice"})),
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(json["code"], "invalid_request");
    }

    #[tokio::test]
    async fn an_environment_gives_back_its_own_approval_in_force_and_nothing_else() {
        let policy = policy();
        let reaches = |policy: &SharedPolicy| {
            read(policy)
                .check_domain(
                    &EnvironmentId::new("dev").unwrap(),
                    &DomainName::parse("api.prod.example.net").unwrap(),
                    Timestamp::now(),
                )
                .is_allowed()
        };
        let id = submit(
            &policy,
            json!({"items": [{"set": "prod"}], "reason": "deploy"}),
        )
        .await;
        let path = format!("/v1/requests/{id}/release");

        // Pending, it is not given back, and the refusal says what it is.
        let (status, json) = env(&policy, DEV_IP, "POST", &path, None).await;
        assert_eq!(status, StatusCode::CONFLICT, "{json}");
        assert_eq!(json["code"], "not_in_force");
        assert_eq!(
            json["message"],
            format!("request {id} is pending; only an approval in force is given back")
        );

        let (status, json) = admin(
            &policy,
            "POST",
            &format!("/v1/requests/{id}/approve"),
            Some(json!({"by": "alice", "expires_in": "1h"})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert!(reaches(&policy));

        // Another environment's request is unknown, as is one that does not exist.
        for (peer, path) in [
            (Ipv4Addr::new(10, 0, 0, 7), path.as_str()),
            (DEV_IP, "/v1/requests/nope/release"),
            (DEV_IP, "/v1/requests/Not%20An%20Id/release"),
        ] {
            let (status, json) = env(&policy, peer, "POST", path, None).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{peer} {path}: {json}");
            assert_eq!(json["code"], "unknown_request");
        }
        // An address of no environment's is told so first, whatever the id, as by GET.
        for path in [path.as_str(), "/v1/requests/Not%20An%20Id/release"] {
            let (status, json) = env(&policy, STRANGER_IP, "POST", path, None).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {json}");
            assert_eq!(json["code"], "unknown_environment");
            let shown = path.trim_end_matches("/release");
            let (status, json) = env(&policy, STRANGER_IP, "GET", shown, None).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{shown}: {json}");
            assert_eq!(json["code"], "unknown_environment");
        }
        assert!(reaches(&policy));

        // Its own environment gives it back: the grant ends at once, and the trail says so.
        let (status, json) = env(&policy, DEV_IP, "POST", &path, None).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["id"], id);
        assert_eq!(json["state"], "released");
        assert!(json["at"].is_string());
        assert!(!reaches(&policy));
        let (_, json) = env(&policy, DEV_IP, "GET", &format!("/v1/requests/{id}"), None).await;
        assert_eq!(json["state"], "released");
        let released: Vec<_> = read(&policy)
            .store()
            .audit_since(Timestamp::UNIX_EPOCH, None)
            .unwrap()
            .into_iter()
            .filter(|event| event.kind == "request.released")
            .collect();
        assert_eq!(released.len(), 1, "{released:?}");
        assert_eq!(released[0].via.as_deref(), Some("environment"));
        assert_eq!(released[0].environment.as_deref(), Some("dev"));
        assert_eq!(released[0].subject.as_deref(), Some(id.as_str()));

        // Once.
        let (status, json) = env(&policy, DEV_IP, "POST", &path, None).await;
        assert_eq!(status, StatusCode::CONFLICT, "{json}");
        assert_eq!(json["code"], "not_in_force");
        assert_eq!(
            json["message"],
            format!("request {id} is given back already; only an approval in force is given back")
        );

        // An approval past its expiry is still `approved` to GET, and has nothing to give back:
        // refused as not in force, not as not approved.
        let lapsed = submit(
            &policy,
            json!({"items": [{"set": "prod"}], "reason": "deploy"}),
        )
        .await;
        let now = Timestamp::now();
        let ended = now - SignedDuration::from_mins(30);
        write(&policy)
            .approve_request(
                &RequestId::new(lapsed.as_str()).unwrap(),
                &UserId::new("alice").unwrap(),
                now - SignedDuration::from_hours(1),
                Some(ended),
                Via::AdminApi,
            )
            .unwrap();
        let (_, json) = env(
            &policy,
            DEV_IP,
            "GET",
            &format!("/v1/requests/{lapsed}"),
            None,
        )
        .await;
        assert_eq!(json["state"], "approved");
        let (status, json) = env(
            &policy,
            DEV_IP,
            "POST",
            &format!("/v1/requests/{lapsed}/release"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{json}");
        assert_eq!(json["code"], "not_in_force");
        assert_eq!(
            json["message"],
            format!(
                "request {lapsed} is approved until {ended}, which has passed; only an approval in force is given back"
            )
        );
    }
}
