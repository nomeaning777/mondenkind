//! The user API: what people reach over the tailnet, on ProxyBox's own node.
//!
//! Nobody says who they are. The connection comes from a tailnet address; the tailnet's
//! directory says whose device that is; the definitions map the login to a user through the
//! `tailscale` contact. Tagged devices (servers, agent hosts) are nobody to Tailscale and so
//! to ProxyBox: an agent on one cannot act as the person who set it up.

use std::net::IpAddr;
use std::sync::Arc;

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::routing::get;
use axum::{Json, Router};
use mondenkind_api as api;
use mondenkind_core::UserId;
use mondenkind_tailnet::Directory;
use tracing::{info, warn};

use crate::api::{ApiError, ApiResult};
use crate::definitions::TAILSCALE_CHANNEL;
use crate::state::{SharedPolicy, read};
use crate::tailnet::TailnetPeer;

/// What every handler works with.
#[derive(Clone)]
pub struct UserApiState {
    pub policy: SharedPolicy,
    /// Says whose device is behind a tailnet address.
    pub directory: Arc<dyn Directory>,
}

/// Routes for people. Serve with `into_make_service_with_connect_info::<TailnetPeer>()`.
pub fn user_router(state: UserApiState) -> Router {
    Router::new().route("/v1/me", get(me)).with_state(state)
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

async fn me(person: Person) -> ApiResult<api::Me> {
    Ok(Json(api::Me {
        user: person.user.to_string(),
        login: person.login,
        device: person.device,
    }))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::{Ipv4Addr, SocketAddr};

    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use mondenkind_core::{Attachment, Policy, Principal};
    use mondenkind_store::{Contacts, Definitions};
    use mondenkind_tailnet::fake::FakeDirectory;
    use serde_json::{Value, json};
    use tower::ServiceExt;

    use super::*;

    const LAPTOP: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 10);
    const SERVER: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 11);
    const UNMAPPED: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 12);
    const NOBODY: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 13);

    /// alice is `alice@example.com`; her laptop, a tagged server she added, and a device of a
    /// login no user carries are on the tailnet.
    fn router() -> Router {
        let alice = UserId::new("alice").unwrap();
        let policy = Policy::new(
            vec![],
            BTreeMap::from([(Principal::User(alice.clone()), Attachment::default())]),
            vec![],
        )
        .unwrap();
        let mut definitions = Definitions::default();
        definitions.contacts.insert(
            alice,
            Contacts::from([(TAILSCALE_CHANNEL.to_owned(), "alice@example.com".to_owned())]),
        );
        let directory = FakeDirectory::new();
        directory.add_personal("laptop", "alice@example.com", LAPTOP.into());
        directory.add(
            "server",
            "alice@example.com",
            SERVER.into(),
            &["tag:servers"],
        );
        directory.add_personal("phone", "mallory@example.com", UNMAPPED.into());
        user_router(UserApiState {
            policy: crate::state::shared_in_memory_with(policy, definitions),
            directory: Arc::new(directory),
        })
    }

    async fn get(router: Router, peer: Ipv4Addr, path: &str) -> (StatusCode, Value) {
        let mut request = Request::get(path).body(Body::empty()).unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(TailnetPeer(SocketAddr::from((peer, 40000)))));
        let response = router.oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    #[tokio::test]
    async fn a_person_is_their_own_device_and_nothing_else() {
        let router = router();
        let (status, body) = get(router.clone(), LAPTOP, "/v1/me").await;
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
            let (status, body) = get(router.clone(), peer, "/v1/me").await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{peer}");
            assert_eq!(body["code"], "unknown_person", "{peer}");
            assert!(
                body["message"].as_str().unwrap().starts_with(why),
                "{peer}: {body}"
            );
        }
    }
}
