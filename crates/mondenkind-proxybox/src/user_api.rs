//! The user API: what people reach over the tailnet, on ProxyBox's own node.
//!
//! Nobody says who they are. The connection comes from a tailnet address; the tailnet's
//! directory says whose device that is; the definitions map the login to a user through the
//! `tailscale` contact. Tagged devices (servers, agent hosts) are nobody to Tailscale and so
//! to ProxyBox: an agent on one cannot act as the person who set it up.
//!
//! A person sees the environments they approve for and the requests from them, and decides
//! those requests as themselves. Everything else, other people's environments included, is
//! not there as far as they can tell.

use std::net::IpAddr;
use std::sync::Arc;

use axum::extract::{ConnectInfo, FromRequestParts, Path, Query, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::routing::{get, post};
use axum::{Json, Router};
use jiff::Timestamp;
use mondenkind_api as api;
use mondenkind_core::{IsolatedEnvironment, PermissionRequest, Policy, UserId};
use mondenkind_tailnet::Directory;
use tracing::{info, warn};

use crate::api::{
    ApiError, ApiResult, ListQuery, environment_view, find_request, request_view, state_name,
};
use crate::definitions::TAILSCALE_CHANNEL;
use crate::duration::span_to_duration;
use crate::notify::Notifications;
use crate::state::{SharedPolicy, read, write};
use crate::tailnet::{Nodes, TailnetPeer};

/// What every handler works with.
#[derive(Clone)]
pub struct UserApiState {
    pub policy: SharedPolicy,
    /// Says whose device is behind a tailnet address.
    pub directory: Arc<dyn Directory>,
    /// Told about decided requests.
    pub notifications: Notifications,
    /// The environments' tailnet nodes.
    pub nodes: Option<Arc<Nodes>>,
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
        .with_state(state)
}

/// The person behind a request, as handlers receive them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Person {
    pub user: UserId,
    /// Their tailnet login.
    pub login: String,
    /// The device they are calling from.
    pub device: String,
}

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
        identify(state, peer.ip()).await
    }
}

/// Who is at `address`, or why nobody is.
async fn identify(state: &UserApiState, address: IpAddr) -> Result<Person, ApiError> {
    let device = state.directory.device_at(address).await.map_err(|error| {
        warn!(%address, %error, "the tailnet's directory did not answer");
        ApiError::new(
            StatusCode::BAD_GATEWAY,
            api::ErrorCode::Internal,
            "the tailnet's directory did not answer",
        )
    })?;
    let Some(device) = device else {
        info!(%address, "refused: no device at the address");
        return Err(ApiError::unknown_person(
            "your address belongs to no device on the tailnet",
        ));
    };
    if device.user.is_empty() || !device.tags.is_empty() {
        info!(%address, device = %device.hostname, tags = ?device.tags, "refused: a tagged device is nobody");
        return Err(ApiError::unknown_person(format!(
            "device {} is tagged, so it is nobody; the user API is for people's own devices",
            device.hostname
        )));
    }
    let user = read(&state.policy)
        .user_by_contact(TAILSCALE_CHANNEL, &device.user)
        .cloned();
    let Some(user) = user else {
        info!(%address, device = %device.hostname, login = %device.user, "refused: the login belongs to no user");
        return Err(ApiError::unknown_person(format!(
            "login {} (device {}) belongs to no user",
            device.user, device.hostname
        )));
    };
    Ok(Person {
        user,
        login: device.user,
        device: device.hostname,
    })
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
    policy.approve_request(&id, &person.user, now, expires_at)?;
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
    policy.deny_request(&id, &person.user, Timestamp::now(), body.reason)?;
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
    policy.revoke_request(&id, &person.user, Timestamp::now())?;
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
    use mondenkind_tailnet::fake::FakeDirectory;
    use serde_json::{Value, json};
    use tower::ServiceExt;

    use super::*;

    const LAPTOP: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 10);
    const SERVER: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 11);
    const UNMAPPED: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 12);
    const NOBODY: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 13);
    const BOBS_LAPTOP: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 20);

    /// alice is `alice@example.com`, bob `bob@example.com`. alice owns `dev` and is, with
    /// carol, a member of `ops`, which owns `shared`; bob owns `other`. All three may
    /// request `prod` (1h at most). On the tailnet: alice's laptop, a tagged server she
    /// added, a device of a login no user carries, and bob's laptop.
    fn router() -> (Router, SharedPolicy) {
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
        let directory = FakeDirectory::new();
        directory.add_personal("laptop", "alice@example.com", LAPTOP.into());
        directory.add(
            "server",
            "alice@example.com",
            SERVER.into(),
            &["tag:servers"],
        );
        directory.add_personal("phone", "mallory@example.com", UNMAPPED.into());
        directory.add_personal("bobs-laptop", "bob@example.com", BOBS_LAPTOP.into());
        let policy = crate::state::shared_in_memory_with(policy, definitions);
        let router = user_router(UserApiState {
            policy: policy.clone(),
            directory: Arc::new(directory),
            notifications: Notifications::none(),
            nodes: None,
        });
        (router, policy)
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
        let (router, _) = router();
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
        let (router, policy) = router();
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
        let (router, policy) = router();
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
