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
use axum::routing::{get, post};
use axum::{Json, Router};
use jiff::Timestamp;
use mondenkind_api as api;
use mondenkind_core::{IsolatedEnvironment, PermissionRequest, Policy, UserId};
use tracing::info;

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
    /// The issuer of the tokens programs inside check, whose public keys are read here.
    pub jwt: Option<Arc<crate::jwt::Jwt>>,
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

/// The request `id` if `person` approves for its environment. Otherwise it is unknown to
/// them: other people's requests are not revealed, not even their existence.
fn visible_request<'a>(
    policy: &'a Policy,
    person: &Person,
    id: &str,
) -> Result<&'a PermissionRequest, ApiError> {
    let request = find_request(policy, id)?;
    policy
        .environment(&request.environment)
        .filter(|environment| approves_for(policy, &person.user, environment))
        .map(|_| request)
        .ok_or_else(|| ApiError::unknown_request(id))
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
    State(UserApiState { policy, nodes, .. }): State<UserApiState>,
    person: Person,
) -> ApiResult<Vec<api::Environment>> {
    let policy = read(&policy);
    Ok(Json(
        policy
            .environments()
            .filter(|environment| approves_for(&policy, &person.user, environment))
            .map(|environment| environment_view(&policy, nodes.as_deref(), environment))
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
            .filter(|request| {
                policy
                    .environment(&request.environment)
                    .is_some_and(|environment| approves_for(&policy, &person.user, environment))
            })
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
        };
        let environment = |id: &str, owner: Principal| {
            IsolatedEnvironment::new(EnvironmentId::new(id).unwrap(), owner)
        };
        let policy = Policy::build(
            vec![prod],
            BTreeMap::from([
                (user("alice"), requests_prod.clone()),
                (user("bob"), requests_prod.clone()),
                (user("carol"), Attachment::default()),
                (Principal::Group(ops.clone()), requests_prod),
            ]),
            vec![
                environment("dev", user("alice")),
                environment("other", user("bob")),
                environment("shared", Principal::Group(ops.clone())),
            ],
            BTreeMap::new(),
            BTreeMap::from([(
                ops,
                BTreeSet::from([UserId::new("alice").unwrap(), UserId::new("carol").unwrap()]),
            )]),
        )
        .unwrap();
        let mut definitions = Definitions::default();
        for (name, login) in [("alice", "alice@example.com"), ("bob", "bob@example.com")] {
            definitions.contacts.insert(
                UserId::new(name).unwrap(),
                Contacts::from([(TAILSCALE_CHANNEL.to_owned(), login.to_owned())]),
            );
        }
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
                },
                None,
            )
            .await
            .unwrap();
        let policy = crate::state::shared_in_memory_with(policy, definitions);
        let router = user_router(UserApiState {
            policy: policy.clone(),
            identity: Arc::new(Identity::new(policy.clone(), node)),
            notifications: Notifications::none(),
            nodes: None,
            jwt,
        });
        (router, policy)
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
