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
        .route("/v1/secrets", get(list_secrets))
        .route("/v1/secrets/{name}", get(get_secret))
        .route("/v1/ssh", get(list_ssh_keys))
        .route("/v1/ssh/sign", post(sign_ssh))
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
            | PolicyError::EnvironmentNotRequestable(_) => (S::FORBIDDEN, Code::NotRequestable),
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
            | PolicyError::UnknownEnvironmentOwner { .. } => {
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
            WriteError::Store(_) => {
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

async fn list_ssh_keys(
    State(ApiState { policy, .. }): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> ApiResult<Vec<api::SshKey>> {
    let policy = read(&policy);
    let environment = identify(&policy, peer.ip())?;
    let keys = ssh_keys(&policy, environment, Timestamp::now())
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
    Ok(Json(keys))
}

/// The most that is signed: a login is a few hundred bytes.
const SSH_DATA_LIMIT: usize = 16 * 1024;

/// Signs a login with an SSH key ProxyBox holds, if a set the environment holds allows
/// that login: to that server, under that name. The key stays here.
async fn sign_ssh(
    State(ApiState {
        policy, env_log, ..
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
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            api::ErrorCode::UnknownSecret,
            "no permission set this environment holds logs in with that key",
        ));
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
        &environment_names,
        environment,
    )))
}

/// An environment as it and its approvers see it: the grants it holds now, the sets it may
/// ask for, its tailnet node if its definition gives it one, what it opens to other
/// environments, and the ones it reaches itself.
pub(crate) fn environment_view(
    policy: &PersistentPolicy,
    nodes: Option<&Nodes>,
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
                .filter(|status| status.hostname == spec.hostname)
                .map(|status| status.addresses)
                .unwrap_or_default(),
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
    api::Environment {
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

/// What the environment needs to set itself up: ProxyBox's listeners as reached, and the
/// git hosts to rewrite (github.com, and the GitHub Enterprise Servers of the Apps its
/// principals declare).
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
    {
        let policy = read(&policy);
        identify(&policy, peer.ip())?;
    }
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
async fn environment_env(
    State(ApiState { policy, .. }): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: axum::http::HeaderMap,
) -> Result<Response, ApiError> {
    let policy = read(&policy);
    let environment = identify(&policy, peer.ip())?;
    let variables = declared_env(&policy, environment);
    let tag = env_tag(&policy, &variables);
    let unchanged = headers
        .get_all(axum::http::header::IF_NONE_MATCH)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|candidate| candidate.trim() == tag);
    let etag = [(axum::http::header::ETAG, tag)];
    if unchanged {
        return Ok((StatusCode::NOT_MODIFIED, etag).into_response());
    }
    Ok((etag, Json(variables)).into_response())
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
            })
        })
        .collect();
    Ok(Json(grants))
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
    // Looked up under the lock; the value may take a round trip to GitHub, taken without it.
    let (secret, grant, spec, environment) = {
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
        (secret, grant, spec, environment.clone())
    };
    let scope = grant
        .permission
        .secret()
        .map(|(_, scope)| scope.clone())
        .unwrap_or_default();
    let value = match secrets::resolve(&secret, &spec, &scope, &github).await {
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
    }
}

pub(crate) fn state_name(state: &RequestState) -> &'static str {
    match state {
        RequestState::Pending => "pending",
        RequestState::Approved { .. } => "approved",
        RequestState::Denied { .. } => "denied",
        RequestState::Expired => "expired",
        RequestState::Revoked { .. } => "revoked",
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
        }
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
            },
        );
        let policy = crate::state::shared_in_memory_with(core, definitions);

        // Without a tailnet the node is known by name only.
        let router = environment_router(state(&policy));
        let (_, json) = call(router, DEV_IP, "GET", "/v1/environment", None).await;
        assert_eq!(
            json["tailnet"],
            json!({"hostname": "dev", "addresses": [], "forwards": [{"port": 22, "to": "10.0.0.5:22"}]})
        );

        // Once the nodes are synced its addresses are there.
        let tailnet = std::sync::Arc::new(FakeTailnet::new());
        let nodes = std::sync::Arc::new(Nodes::new(
            tailnet.clone(),
            tailnet.clone(),
            "tag:mondenkind-env".into(),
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

        // A window must be a positive duration.
        for since in ["0s", "soon", "-1h"] {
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
        let _sshd = Stopped(
            Command::new("/usr/sbin/sshd")
                .args(["-D", "-e", "-f", &at("sshd_config")])
                .stdin(Stdio::null())
                .stderr(log("sshd.log"))
                .spawn()
                .unwrap(),
        );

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
        if output(Command::new(&uv).args([
            "run",
            "--no-project",
            "--with",
            "paramiko",
            "python",
            "-c",
            "import paramiko",
        ]))
        .0
        {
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
    /// through it with the CLI's agent, as an `ssh` rule lets it. What a synchronisation
    /// would do at Warpgate is done by hand over its admin API: a user for the environment,
    /// the key ProxyBox made, a role for a time. ProxyBox's own client reads which release
    /// it is, and what Warpgate then does with a session that is open when its role ends has
    /// to be what that release is known to do. Run with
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

        // One call to Warpgate's admin API: the status, and what it answered. Its
        // certificate is one it made for itself.
        let admin = format!("https://127.0.0.1:{http_port}/@warpgate/admin/api");
        let call = |method: &str, path: &str, body: Option<serde_json::Value>| {
            let mut command = Command::new("curl");
            command.args(["-sk", "--max-time", "15", "-X", method]);
            command.args(["-w", "\n%{http_code}"]);
            command.args(["-H", &format!("X-Warpgate-Token: {TOKEN}")]);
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
            mondenkind_warpgate::Api::new(&address, token)
                .unwrap()
                .trusting(&certificate)
                .unwrap()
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
                 PasswordAuthentication no\nKbdInteractiveAuthentication no\n",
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

        // At Warpgate, as its administrator has it: a role, and a target the role reaches.
        let role = made(
            call(
                "POST",
                "/roles",
                Some(serde_json::json!({ "name": "trial-hosts" })),
            ),
            "role",
        );
        let target = made(
            call(
                "POST",
                "/targets",
                Some(serde_json::json!({
                    "name": "trial-host",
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

        // What the synchronisation would make: a user for the environment, named after it
        // and its owner, who logs in with a key and nothing else. And one for another
        // environment, to be given the same key by mistake.
        let username = "mk.user.alice.dev";
        let stranger = "mk.user.bob.dev";
        let user_named = |name: &str| {
            let user = made(
                call(
                    "POST",
                    "/users",
                    Some(serde_json::json!({ "username": name, "description": "mondenkind" })),
                ),
                "user",
            );
            let (status, json) = call(
                "PUT",
                &format!("/users/{user}"),
                Some(serde_json::json!({
                    "username": name,
                    "description": "mondenkind",
                    "credential_policy": { "ssh": ["PublicKey"] },
                })),
            );
            assert_eq!(status, 200, "{json}");
            user
        };
        let user = user_named(username);
        let other = user_named(stranger);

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
             host_keys = {host_keys:?}, users = [\"{username}:*\"] }}]\n\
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
        for holder in [&user, &other] {
            let (status, json) = call(
                "POST",
                &format!("/users/{holder}/credentials/public-keys"),
                Some(serde_json::json!({
                    "label": "mondenkind",
                    "openssh_public_key": key.public_key,
                })),
            );
            assert_eq!(status, 201, "{json}");
        }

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
        let login = format!("{username}:trial-host@localhost");
        let failed_attempts = || {
            call("GET", "/login-protection/status", None).1["failed_attempts_last_hour"].as_u64()
        };
        let until = |seconds: i64| {
            (Timestamp::now() + jiff::SignedDuration::from_secs(seconds)).to_string()
        };
        let assignment = |holder: &str| format!("/users/{holder}/roles/{role}");

        // Without the role: ProxyBox signs, since the name is the environment's, and
        // Warpgate knows the user and lets it in nowhere.
        let nowhere = ssh(&login, "echo reached");
        assert_ne!(nowhere.1, "reached\n", "{}", watch_log());
        assert!(nowhere.2.contains("Permission denied"), "{}", nowhere.2);
        println!(
            "without the role: refused by Warpgate; failed attempts counted there: {:?}",
            failed_attempts()
        );

        // With the role, for a time: in, through the agent, and to the target as Warpgate.
        for holder in [&user, &other] {
            let (status, json) = call(
                "POST",
                &assignment(holder),
                Some(serde_json::json!({ "expires_at": until(600) })),
            );
            assert_eq!(status, 201, "{json}");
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

        // The same key registered for another user, as a mistake would have it: Warpgate
        // would take the login, and ProxyBox does not sign one under that name.
        let before = failed_attempts();
        let refused = ssh(&format!("{stranger}:trial-host@localhost"), "echo reached");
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
        for way in ["runs out", "is taken away"] {
            // Granting again what has ended gives it back; what is in force stays as it is.
            let (status, json) = call(
                "POST",
                &assignment(&user),
                Some(serde_json::json!({ "expires_at": until(600) })),
            );
            assert_eq!(status, 201, "{json}");
            let mut held = Stopped(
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
            );
            let mut open = Vec::new();
            for _ in 0..50 {
                open = open_sessions();
                if !open.is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            assert_eq!(open.len(), 1, "{}\n{}", watch_log(), warpgate_log());
            let (status, json) = match way {
                "runs out" => call(
                    "PUT",
                    &assignment(&user),
                    Some(serde_json::json!({ "expires_at": until(3) })),
                ),
                _ => call("DELETE", &assignment(&user), None),
            };
            assert!(matches!(status, 200 | 204), "{status} {json}");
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
}
