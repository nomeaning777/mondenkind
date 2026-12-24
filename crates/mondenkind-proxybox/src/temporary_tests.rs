//! Temporary secrets from end to end: declared by an environment over its API, shown to its
//! approvers, given its value over the user API, used, and forgotten in every way a request
//! goes out of force.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use jiff::{SignedDuration, Timestamp};
use mondenkind_api as api;
use mondenkind_core::{
    Attachment, EnvironmentId, IsolatedEnvironment, PermissionRequest, Principal, RequestId,
    RequestLimits, RequestState, RequestedItem, SecretName, SecretRef, UserId,
};
use mondenkind_http::RequestHandler;
use mondenkind_store::{Contacts, Definitions, Store, Via};
use mondenkind_tailnet::fake::FakeTailnet;
use mondenkind_tailnet::{NodeConfig, Tailnet};
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::api::{ApiState, Listeners, admin_router, environment_router};
use crate::approval::PolicyDecisionHandler;
use crate::definitions::{SLACK_CHANNEL, TAILSCALE_CHANNEL};
use crate::identity::Identity;
use crate::notify::Notifications;
use crate::state::{PersistentPolicy, SharedPolicy, read, write};
use crate::tailnet::TailnetPeer;
use crate::user_api::{UserApiState, user_router};

const DEV: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 5);
const DEV2: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 6);
const OTHER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 7);
const ALICES_LAPTOP: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 10);
const BOBS_LAPTOP: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 20);
const ALICE_IN_SLACK: &str = "U0ALICE";

fn user(name: &str) -> Principal {
    Principal::User(UserId::new(name).unwrap())
}

fn alice() -> UserId {
    UserId::new("alice").unwrap()
}

/// alice owns `dev` (10.0.0.5) and `dev2` (10.0.0.6); bob owns `other` (10.0.0.7), or `dev`
/// too when `dev_is_bobs`. Nothing is granted: api.pulumi.com is reached by asking. Without
/// `dev`, when not `with_dev`.
fn definitions(with_dev: bool, dev_is_bobs: bool) -> Definitions {
    let environment = |id: &str, owner: Principal, address: Ipv4Addr| {
        let mut environment = IsolatedEnvironment::new(EnvironmentId::new(id).unwrap(), owner);
        environment
            .addresses
            .insert(format!("{address}/32").parse().unwrap());
        environment
    };
    let mut environments = vec![
        environment("dev2", user("alice"), DEV2),
        environment("other", user("bob"), OTHER),
    ];
    if with_dev {
        let owner = if dev_is_bobs { "bob" } else { "alice" };
        environments.push(environment("dev", user(owner), DEV));
    }
    let web = mondenkind_core::PermissionSet::new(
        mondenkind_core::PermissionSetId::new("web").unwrap(),
        vec![mondenkind_core::Permission::domain(
            "example.com".parse().unwrap(),
        )],
    );
    let mut definitions = Definitions {
        permission_sets: vec![web],
        attachments: BTreeMap::from([
            (
                user("alice"),
                Attachment {
                    requestable: vec![mondenkind_core::PermissionSetId::new("web").unwrap()],
                    ..Attachment::default()
                },
            ),
            (user("bob"), Attachment::default()),
        ]),
        environments,
        ..Definitions::default()
    };
    for (name, login, slack) in [
        ("alice", "alice@example.com", ALICE_IN_SLACK),
        ("bob", "bob@example.com", "U0BOB"),
    ] {
        definitions.contacts.insert(
            UserId::new(name).unwrap(),
            Contacts::from([
                (TAILSCALE_CHANNEL.to_owned(), login.to_owned()),
                (SLACK_CHANNEL.to_owned(), slack.to_owned()),
            ]),
        );
    }
    definitions
}

/// ProxyBox, as environments, people and the operator reach it.
struct World {
    policy: SharedPolicy,
    environments: Router,
    people: Router,
    admin: Router,
    injector: Arc<crate::http::PolicyRequestHandler>,
}

/// ProxyBox over a store that holds [`definitions`] and whatever `prepare` put in it.
async fn proxybox_with(prepare: impl FnOnce(&Store)) -> World {
    crate::secrets::test_vault();
    let store = Arc::new(Store::open_in_memory().unwrap());
    store
        .replace_definitions(&definitions(true, false))
        .unwrap();
    prepare(&store);
    let policy =
        crate::state::share(PersistentPolicy::load(store, RequestLimits::default()).unwrap());
    let tailnet = FakeTailnet::new();
    tailnet.add_device_at(
        "laptop",
        &[],
        Some("alice@example.com"),
        Some(ALICES_LAPTOP.into()),
    );
    tailnet.add_device_at(
        "bobs-laptop",
        &[],
        Some("bob@example.com"),
        Some(BOBS_LAPTOP.into()),
    );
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
    let github = Arc::new(crate::github::tests::test_minter());
    let injector = Arc::new(crate::http::PolicyRequestHandler::new(
        policy.clone(),
        github.clone(),
    ));
    let state = ApiState {
        policy: policy.clone(),
        notifications: Notifications::none(),
        approval_channel: None,
        authority: None,
        github: github.clone(),
        injector: injector.clone(),
        mcp: Arc::new(crate::mcp::Relay::new().unwrap()),
        nodes: None,
        dist_dir: std::path::PathBuf::from("/nonexistent"),
        env_log: Arc::new(crate::env_log::EnvLog::new()),
        gcp: None,
        jwt: None,
        listeners: Listeners::default(),
        environment_names: Default::default(),
        warpgate: None,
        egresses: None,
    };
    let people = user_router(UserApiState {
        policy: policy.clone(),
        identity: Arc::new(Identity::new(policy.clone(), node)),
        notifications: Notifications::none(),
        nodes: None,
        jwt: None,
        github_logins: Arc::new(crate::github_login::Logins::new(policy.clone(), github)),
        // Nothing listens there: no test here reaches Google, PagerDuty or Slack.
        google_logins: Arc::new(crate::google_login::Logins::new(
            policy.clone(),
            Arc::new(crate::google::tests::test_google(
                "http://127.0.0.1:9".to_owned(),
            )),
        )),
        pagerduty_logins: Arc::new(crate::pagerduty_login::Logins::new(
            policy.clone(),
            Arc::new(crate::pagerduty::tests::test_pagerduty(
                "http://127.0.0.1:9".to_owned(),
            )),
        )),
        slack_logins: Arc::new(crate::slack_login::Logins::new(
            policy.clone(),
            Arc::new(crate::slack::tests::test_slack(
                "http://127.0.0.1:9".to_owned(),
            )),
        )),
        environment_names: Default::default(),
        egresses: None,
    });
    World {
        environments: environment_router(state.clone()),
        admin: admin_router(state),
        people,
        policy,
        injector,
    }
}

async fn proxybox() -> World {
    proxybox_with(|_| {}).await
}

async fn call<P: Clone + Send + Sync + 'static>(
    router: &Router,
    peer: P,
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
    request.extensions_mut().insert(ConnectInfo(peer));
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let json = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
    };
    (status, json)
}

impl World {
    async fn env(
        &self,
        peer: Ipv4Addr,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        call(
            &self.environments,
            SocketAddr::from((peer, 40000)),
            method,
            path,
            body,
        )
        .await
    }

    async fn person(
        &self,
        peer: Ipv4Addr,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        call(
            &self.people,
            TailnetPeer(SocketAddr::from((peer, 40000))),
            method,
            path,
            body,
        )
        .await
    }

    async fn operator(&self, method: &str, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        call(
            &self.admin,
            SocketAddr::from((Ipv4Addr::LOCALHOST, 40000)),
            method,
            path,
            body,
        )
        .await
    }

    /// Submits `body` from `peer`, which ProxyBox takes; the request's id.
    async fn declare(&self, peer: Ipv4Addr, body: Value) -> String {
        let (status, json) = self.env(peer, "POST", "/v1/requests", Some(body)).await;
        assert_eq!(status, StatusCode::CREATED, "{json}");
        json["id"].as_str().unwrap().to_owned()
    }

    /// Gives `value` for request `id`, as alice; the request as it then is.
    async fn fill(&self, id: &str, value: &str) -> Value {
        let (status, json) = self
            .person(
                ALICES_LAPTOP,
                "POST",
                &format!("/v1/requests/{id}/fill"),
                Some(json!({ "value": value })),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        json
    }

    /// The requests whose temporary secrets' values the store keeps.
    fn kept(&self) -> Vec<String> {
        read(&self.policy)
            .store()
            .temporary_secrets()
            .unwrap()
            .into_iter()
            .map(|secret| secret.request.to_string())
            .collect()
    }

    /// Whether ProxyBox holds the value of `owner`'s secret `name`, beside the others.
    fn holds(&self, owner: &str, name: &str) -> bool {
        read(&self.policy)
            .definitions()
            .secret(&owner.parse().unwrap(), &SecretName::new(name).unwrap())
            .is_some()
    }

    /// What `peer`'s `GET {path}` to `host`, asking for the secret as `token <placeholder>`,
    /// carries in `Authorization` once ProxyBox has seen it; why it was refused otherwise.
    async fn authorization(&self, peer: Ipv4Addr, host: &str) -> Result<Option<String>, String> {
        let (mut parts, ()) = axum::http::Request::builder()
            .method("GET")
            .uri("/api/user/stacks")
            .header("authorization", "token mondenkind-injected")
            .body(())
            .unwrap()
            .into_parts();
        self.injector
            .inspect(SocketAddr::from((peer, 40000)), host, &mut parts)
            .await
            .map_err(|rejection| format!("{rejection:?}"))?;
        Ok(parts
            .headers
            .get("authorization")
            .map(|value| value.to_str().unwrap().to_owned()))
    }

    /// The audit trail's events of `kind`.
    fn audited(&self, kind: &str) -> Vec<mondenkind_store::AuditEvent> {
        read(&self.policy)
            .store()
            .audit_since(Timestamp::UNIX_EPOCH, None)
            .unwrap()
            .into_iter()
            .filter(|event| event.kind == kind)
            .collect()
    }
}

/// The Pulumi example: `temporary-pulumi` put into api.pulumi.com's `Authorization` as
/// `token {value}`, with the host, for 2h.
fn pulumi() -> Value {
    json!({
        "items": [
            { "permission": { "domain": "api.pulumi.com" } },
            { "temporary_secret": {
                "name": "temporary-pulumi",
                "inject": [{ "domain": "api.pulumi.com", "header": "Authorization", "format": "token {value}" }],
            } },
        ],
        "reason": "stack dev の pulumi up に Pulumi のトークンが必要",
        "requested_for": "2h",
    })
}

/// `temporary-db`, read by the environment, for 1h.
fn readable() -> Value {
    json!({
        "items": [{ "temporary_secret": { "name": "temporary-db", "readable": true } }],
        "reason": "migrate the database",
        "requested_for": "1h",
    })
}

#[tokio::test]
async fn the_pulumi_example_goes_through_and_the_value_is_only_ever_injected() {
    let world = proxybox().await;
    let id = world.declare(DEV, pulumi()).await;

    // Shown to the approvers with no button that approves, and what to run instead.
    let (_, view) = world
        .env(DEV, "GET", &format!("/v1/requests/{id}"), None)
        .await;
    assert_eq!(view["state"], "pending");
    assert_eq!(view["max_duration"], "PT24H");
    let view: api::PermissionRequest = serde_json::from_value(view).unwrap();
    let message = mondenkind_slack::render(&view);
    let text = serde_json::to_string(&message.blocks).unwrap();
    assert!(!text.contains("\"approve"), "{text}");
    assert!(text.contains("\"deny\""), "{text}");
    assert!(
        text.contains(&format!("`mondenkind user secret fill {id}`")),
        "{text}"
    );
    assert!(text.contains("*sent to `api.pulumi.com`*"), "{text}");

    // Approved by no way that does not give the value.
    let approve = format!("/v1/requests/{id}/approve");
    let (status, json) = world
        .person(
            ALICES_LAPTOP,
            "POST",
            &approve,
            Some(json!({ "expires_in": "2h" })),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{json}");
    assert_eq!(json["code"], "value_required");
    assert!(
        json["message"]
            .as_str()
            .unwrap()
            .contains(&format!("mondenkind user secret fill {id}")),
        "{json}"
    );
    let (status, json) = world
        .operator(
            "POST",
            &approve,
            Some(json!({ "by": "alice", "expires_in": "2h" })),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{json}");
    assert_eq!(json["code"], "value_required");
    let slack = PolicyDecisionHandler::new(world.policy.clone(), SLACK_CHANNEL);
    let refused = mondenkind_approval::DecisionHandler::decide(
        &slack,
        mondenkind_approval::Decision {
            request: id.clone(),
            actor: mondenkind_approval::Actor::new(ALICE_IN_SLACK),
            action: mondenkind_approval::Action::Approve {
                expires_in: Some("2h".parse().unwrap()),
            },
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(&refused, mondenkind_approval::DecisionError::Refused(error) if error.code == api::ErrorCode::ValueRequired),
        "{refused:?}"
    );
    let (_, view) = world
        .env(DEV, "GET", &format!("/v1/requests/{id}"), None)
        .await;
    assert_eq!(view["state"], "pending");
    // Not injected while it waits: nothing reaches api.pulumi.com yet.
    assert!(world.authorization(DEV, "api.pulumi.com").await.is_err());

    // The value is alice's to give, not bob's, and for no longer than asked.
    let fill = format!("/v1/requests/{id}/fill");
    let (status, _) = world
        .person(
            BOBS_LAPTOP,
            "POST",
            &fill,
            Some(json!({ "value": "pul-bob" })),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, json) = world
        .person(
            ALICES_LAPTOP,
            "POST",
            &fill,
            Some(json!({ "value": "pul-abc", "expires_in": "3h" })),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{json}");
    let (status, _) = world
        .person(
            ALICES_LAPTOP,
            "POST",
            &fill,
            Some(json!({ "value": " \n" })),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(world.kept().is_empty());

    let before = Timestamp::now();
    let (status, filled) = world
        .person(
            ALICES_LAPTOP,
            "POST",
            &fill,
            Some(json!({ "value": "pul-abc123\n", "expires_in": "1h" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{filled}");
    assert_eq!(filled["state"], "approved");
    assert_eq!(filled["by"], "alice");
    // Counted from when it was given.
    let expires_at: Timestamp = filled["expires_at"].as_str().unwrap().parse().unwrap();
    let approved_at: Timestamp = filled["at"].as_str().unwrap().parse().unwrap();
    assert!(approved_at >= before);
    assert_eq!(
        expires_at.duration_since(approved_at),
        SignedDuration::from_hours(1)
    );
    assert_eq!(world.kept(), vec![id.clone()]);
    // Given once.
    let (status, json) = world
        .person(
            ALICES_LAPTOP,
            "POST",
            &fill,
            Some(json!({ "value": "pul-again" })),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{json}");
    assert_eq!(json["code"], "not_pending");
    // Sealed where it is kept.
    let sealed = &read(&world.policy).store().temporary_secrets().unwrap()[0];
    assert!(!sealed.sealed.windows(10).any(|w| w == b"pul-abc123"));

    // Put into api.pulumi.com as declared...
    assert_eq!(
        world
            .authorization(DEV, "api.pulumi.com")
            .await
            .unwrap()
            .as_deref(),
        Some("token pul-abc123")
    );
    // ...and never handed to the environment.
    let (status, json) = world
        .env(DEV, "GET", "/v1/secrets/temporary-pulumi", None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{json}");
    assert_eq!(json["code"], "secret_not_readable");
    assert!(!json.to_string().contains("pul-abc123"));
    let (status, listed) = world.env(DEV, "GET", "/v1/secrets", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        listed,
        json!([{
            "name": "user:alice/temporary-pulumi",
            "kind": "opaque",
            "description": "",
            "source": format!("request:{id}"),
            "expires_at": filled["expires_at"],
            "inject": [{ "domain": "api.pulumi.com", "header": "Authorization" }],
            "readable": false,
            "temporary": true,
        }])
    );

    // The trail says who gave it, for which request.
    let stored = world.audited("secret.stored");
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].actor.as_deref(), Some("alice"));
    assert_eq!(stored[0].via.as_deref(), Some("tailnet"));
    assert_eq!(stored[0].environment.as_deref(), Some("dev"));
    assert_eq!(
        stored[0].subject.as_deref(),
        Some("user:alice/temporary-pulumi")
    );
    assert_eq!(stored[0].detail["request"], id);
    assert!(!format!("{stored:?}").contains("pul-abc123"));
}

#[tokio::test]
async fn a_readable_secret_is_handed_to_its_environment() {
    let world = proxybox().await;
    let id = world.declare(DEV, readable()).await;
    world.fill(&id, "db-password").await;
    // A name in full keeps its slash in one segment of the path, as the CLI sends it.
    for name in ["temporary-db", "user:alice%2Ftemporary-db"] {
        let (status, json) = world
            .env(DEV, "GET", &format!("/v1/secrets/{name}"), None)
            .await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["value"], "db-password");
        assert_eq!(json["kind"], "opaque");
        assert!(json["expires_at"].is_string(), "{json}");
    }
    // As `secret exec` reads it: a read like any other, recorded.
    let reads = read(&world.policy)
        .store()
        .secret_reads(&"user:alice/temporary-db".parse().unwrap())
        .unwrap();
    assert_eq!(reads.len(), 2);
    let (_, listed) = world.env(DEV, "GET", "/v1/secrets", None).await;
    assert_eq!(listed[0]["readable"], true);
    assert_eq!(listed[0]["temporary"], true);
}

#[tokio::test]
async fn a_temporary_secret_is_its_environment_s_alone() {
    let world = proxybox().await;
    let id = world.declare(DEV, pulumi()).await;
    world.fill(&id, "pul-abc123").await;

    // Not another environment's, of alice's or of bob's: not used, not read, not listed.
    for peer in [DEV2, OTHER] {
        for name in ["temporary-pulumi", "user:alice%2Ftemporary-pulumi"] {
            let (status, json) = world
                .env(peer, "GET", &format!("/v1/secrets/{name}"), None)
                .await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{peer} {name}: {json}");
            assert_eq!(json["code"], "unknown_secret");
        }
        let (_, listed) = world.env(peer, "GET", "/v1/secrets", None).await;
        assert_eq!(listed, json!([]), "{peer}");
        assert!(world.authorization(peer, "api.pulumi.com").await.is_err());
    }
    // Nor asked for by another environment, by name or in full...
    for name in ["temporary-pulumi", "user:alice/temporary-pulumi"] {
        let (status, json) = world
            .env(
                DEV2,
                "POST",
                "/v1/requests",
                Some(json!({
                    "items": [{ "permission": { "secret": { "name": name } } }],
                    "reason": "mine too",
                })),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{name}: {json}");
        assert_eq!(json["code"], "not_requestable");
    }
    // ...nor declared again under the name while it is in force.
    let (status, json) = world
        .env(DEV2, "POST", "/v1/requests", Some(pulumi()))
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{json}");
    assert!(
        json["message"].as_str().unwrap().contains(&format!(
            "user:alice/temporary-pulumi is in use, by request {id}"
        )),
        "{json}"
    );
    // bob names his own.
    world.declare(OTHER, pulumi()).await;
}

#[tokio::test]
async fn every_declaration_that_is_not_as_it_must_be_is_refused() {
    let world = proxybox().await;
    let inject = json!([{ "domain": "api.pulumi.com", "header": "Authorization" }]);
    let declaring = |item: Value, requested_for: Option<&str>, beside: Option<Value>| {
        let mut items = vec![json!({ "temporary_secret": item })];
        items.extend(beside);
        let mut body = json!({ "items": items, "reason": "r" });
        if let Some(requested_for) = requested_for {
            body["requested_for"] = json!(requested_for);
        }
        body
    };
    for (body, said) in [
        (
            declaring(
                json!({ "name": "pulumi", "readable": true }),
                Some("1h"),
                None,
            ),
            "begins with temporary-",
        ),
        (
            declaring(json!({ "name": "temporary-pulumi" }), Some("1h"), None),
            "neither put into requests nor readable",
        ),
        (
            declaring(
                json!({ "name": "temporary-pulumi", "readable": true }),
                None,
                None,
            ),
            "is declared for a time",
        ),
        (
            declaring(
                json!({ "name": "temporary-pulumi", "readable": true }),
                Some("25h"),
                None,
            ),
            "longer than a temporary secret may last, 24h",
        ),
        (
            declaring(
                json!({ "name": "temporary-pulumi", "inject": [{ "domain": "*.pulumi.com", "header": "Authorization" }] }),
                Some("1h"),
                None,
            ),
            "not to `*.` or `regex:`",
        ),
        (
            declaring(
                json!({ "name": "temporary-pulumi", "inject": [{ "domain": "regex:^api\\.pulumi\\.com$", "header": "Authorization" }] }),
                Some("1h"),
                None,
            ),
            "not to `*.` or `regex:`",
        ),
        (
            declaring(
                json!({ "name": "temporary-a", "readable": true }),
                Some("1h"),
                Some(json!({ "temporary_secret": { "name": "temporary-b", "readable": true } })),
            ),
            "one temporary secret at most",
        ),
        (
            declaring(
                json!({ "name": "temporary-pulumi", "readable": true }),
                Some("1h"),
                Some(
                    json!({ "permission": { "tcp": { "domain": "db.example.com", "ports": ["5432"] } } }),
                ),
            ),
            "not for raw TCP",
        ),
        (
            declaring(
                json!({ "name": "temporary-pulumi", "readable": true }),
                Some("1h"),
                Some(json!({ "set": "web" })),
            ),
            "not for permission set web",
        ),
    ] {
        let (status, json) = world
            .env(DEV, "POST", "/v1/requests", Some(body.clone()))
            .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {json}");
        assert!(
            json["message"].as_str().unwrap().contains(said),
            "{said}: {json}"
        );
    }
    // Into a header the environment has a value put into already, by a declaration it waits on.
    world.declare(DEV, pulumi()).await;
    let again = declaring(
        json!({ "name": "temporary-other", "inject": inject }),
        Some("1h"),
        None,
    );
    let (status, json) = world.env(DEV, "POST", "/v1/requests", Some(again)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{json}");
    assert!(
        json["message"].as_str().unwrap().contains(
            "inject api.pulumi.com Authorization: the environment has a value put into it already"
        ),
        "{json}"
    );
    // Nothing of them was taken.
    let (_, requests) = world.env(DEV, "GET", "/v1/requests", None).await;
    assert_eq!(requests.as_array().unwrap().len(), 1);
    // And none while ProxyBox has no key to seal a value with.
    let error = crate::api::keeps_temporary_secrets(None).unwrap_err();
    assert_eq!(error.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        error
            .body
            .message
            .contains("[secrets] key_file is not configured")
    );
    assert!(crate::api::keeps_temporary_secrets(Some(crate::secrets::test_vault())).is_ok());
}

/// Declares and fills `temporary-pulumi` from `dev`; the request's id.
async fn filled(world: &World) -> String {
    let id = world.declare(DEV, pulumi()).await;
    world.fill(&id, "pul-abc123").await;
    assert_eq!(world.kept(), vec![id.clone()]);
    assert!(world.holds("user:alice", "temporary-pulumi"));
    id
}

/// Whether the trail says `id`'s value was forgotten for `reason`, by `actor`.
fn forgotten(world: &World, id: &str, reason: &str, actor: Option<&str>) {
    let deleted = world.audited("secret.deleted");
    assert!(
        deleted.iter().any(|event| event.detail["request"] == id
            && event.detail["reason"] == reason
            && event.actor.as_deref() == actor
            && event.subject.as_deref() == Some("user:alice/temporary-pulumi")),
        "{deleted:?}"
    );
}

#[tokio::test]
async fn the_value_goes_when_the_request_expires() {
    let world = proxybox().await;
    let id = filled(&world).await;
    let later = Timestamp::now() + SignedDuration::from_hours(2) + SignedDuration::from_secs(1);
    // Not before.
    assert!(
        write(&world.policy)
            .forget_ended_temporary_secrets(Timestamp::now())
            .is_empty()
    );
    let gone = write(&world.policy).forget_ended_temporary_secrets(later);
    assert_eq!(gone, vec![RequestId::new(id.as_str()).unwrap()]);
    assert!(world.kept().is_empty());
    assert!(!world.holds("user:alice", "temporary-pulumi"));
    forgotten(&world, &id, "expired", None);
}

#[tokio::test]
async fn the_value_of_a_request_that_expired_while_proxybox_was_away_goes_when_it_starts() {
    let long_ago: Timestamp = "2026-11-06T10:00:00Z".parse().unwrap();
    let world = proxybox_with(|store| {
        let mut request = PermissionRequest::new(
            RequestId::new("r1").unwrap(),
            EnvironmentId::new("dev").unwrap(),
            vec![RequestedItem::TemporarySecret {
                secret: SecretName::new("temporary-pulumi").unwrap(),
                readable: true,
                inject: Vec::new(),
            }],
            "pulumi up",
            Some(SignedDuration::from_hours(1)),
            long_ago,
        )
        .unwrap();
        request.owner = Some(user("alice"));
        store.record_request(&request, long_ago).unwrap();
        request
            .approve(
                alice(),
                long_ago,
                Some(long_ago + SignedDuration::from_hours(1)),
            )
            .unwrap();
        let secret = SecretRef::new(user("alice"), SecretName::new("temporary-pulumi").unwrap());
        let (nonce, sealed) = crate::secrets::test_vault().seal(&secret, "pul-old");
        store
            .fill_temporary_secret(
                &request,
                long_ago,
                Some(Via::Tailnet),
                &mondenkind_store::TemporarySecret {
                    request: request.id.clone(),
                    nonce,
                    sealed,
                    filled_at: long_ago,
                    filled_by: alice(),
                },
            )
            .unwrap();
    })
    .await;
    assert!(world.kept().is_empty());
    assert!(!world.holds("user:alice", "temporary-pulumi"));
    forgotten(&world, "r1", "expired", None);
}

#[tokio::test]
async fn the_value_goes_with_a_revocation_whoever_revokes() {
    let world = proxybox().await;
    // Over the user API.
    let id = filled(&world).await;
    let (status, json) = world
        .person(
            ALICES_LAPTOP,
            "POST",
            &format!("/v1/requests/{id}/revoke"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["state"], "revoked");
    assert!(world.kept().is_empty());
    assert!(!world.holds("user:alice", "temporary-pulumi"));
    assert!(world.authorization(DEV, "api.pulumi.com").await.is_err());
    forgotten(&world, &id, "revoked", Some("alice"));

    // Over the admin API: the name is free again, and so is the header.
    let id = filled(&world).await;
    let (status, json) = world
        .operator(
            "POST",
            &format!("/v1/requests/{id}/revoke"),
            Some(json!({ "by": "alice" })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert!(world.kept().is_empty());
    forgotten(&world, &id, "revoked", Some("alice"));
}

#[tokio::test]
async fn removing_the_secret_revokes_the_request_that_brought_it() {
    let world = proxybox().await;
    let id = filled(&world).await;
    // bob keeps no secret of alice's.
    let path = "/v1/secrets/user:alice/temporary-pulumi";
    let (status, _) = world.person(BOBS_LAPTOP, "DELETE", path, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(world.kept(), vec![id.clone()]);

    let (status, json) = world.person(ALICES_LAPTOP, "DELETE", path, None).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(
        json,
        json!({ "owner": "user:alice", "name": "temporary-pulumi" })
    );
    assert!(world.kept().is_empty());
    assert!(!world.holds("user:alice", "temporary-pulumi"));
    let (_, view) = world
        .env(DEV, "GET", &format!("/v1/requests/{id}"), None)
        .await;
    assert_eq!(view["state"], "revoked");
    forgotten(&world, &id, "revoked", Some("alice"));
    // Once.
    let (status, json) = world.person(ALICES_LAPTOP, "DELETE", path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{json}");
}

#[tokio::test]
async fn an_environment_gives_its_secret_back() {
    let world = proxybox().await;
    let id = filled(&world).await;
    // Not another environment's to give back.
    let (status, json) = world
        .env(DEV2, "POST", "/v1/secrets/temporary-pulumi/release", None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{json}");
    // Only a temporary secret is given back.
    let (status, _) = world
        .env(DEV, "POST", "/v1/secrets/pulumi/release", None)
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(world.kept(), vec![id.clone()]);

    let (status, json) = world
        .env(DEV, "POST", "/v1/secrets/temporary-pulumi/release", None)
        .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["id"], id);
    assert_eq!(json["state"], "released");
    assert!(world.kept().is_empty());
    assert!(!world.holds("user:alice", "temporary-pulumi"));
    assert!(world.authorization(DEV, "api.pulumi.com").await.is_err());
    let (status, _) = world
        .env(DEV, "GET", "/v1/secrets/temporary-pulumi", None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    forgotten(&world, &id, "released", None);
    let request = read(&world.policy)
        .request(&RequestId::new(id.as_str()).unwrap())
        .unwrap()
        .clone();
    assert!(matches!(request.state, RequestState::Released { .. }));
    let deleted = world.audited("secret.deleted");
    assert_eq!(deleted[0].via.as_deref(), Some("environment"));
    assert_eq!(deleted[0].environment.as_deref(), Some("dev"));
    // Once.
    let (status, _) = world
        .env(DEV, "POST", "/v1/secrets/temporary-pulumi/release", None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_request_given_back_by_its_id_takes_its_secret_along() {
    let world = proxybox().await;
    let id = filled(&world).await;
    let path = format!("/v1/requests/{id}/release");
    // Not another environment's to give back, of the owner's or not.
    for peer in [DEV2, OTHER] {
        let (status, json) = world.env(peer, "POST", &path, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{json}");
        assert_eq!(json["code"], "unknown_request");
    }
    assert_eq!(world.kept(), vec![id.clone()]);

    let (status, json) = world.env(DEV, "POST", &path, None).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["state"], "released");
    assert!(world.kept().is_empty());
    assert!(!world.holds("user:alice", "temporary-pulumi"));
    assert!(world.authorization(DEV, "api.pulumi.com").await.is_err());
    forgotten(&world, &id, "released", None);
    let released = world.audited("request.released");
    assert_eq!(released.len(), 1, "{released:?}");
    assert_eq!(released[0].via.as_deref(), Some("environment"));
    // Neither the name nor the request is given back twice.
    let (status, _) = world
        .env(DEV, "POST", "/v1/secrets/temporary-pulumi/release", None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, json) = world.env(DEV, "POST", &path, None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{json}");
    assert_eq!(json["code"], "not_in_force");
}

#[tokio::test]
async fn the_value_goes_when_its_environment_does_and_the_approval_stays_on_record() {
    // The environment is gone.
    let world = proxybox().await;
    let id = filled(&world).await;
    write(&world.policy)
        .replace_definitions(definitions(false, false), Via::AdminApi, None)
        .unwrap();
    assert!(world.kept().is_empty());
    assert!(!world.holds("user:alice", "temporary-pulumi"));
    forgotten(&world, &id, "environment-gone", None);
    let request = read(&world.policy)
        .request(&RequestId::new(id.as_str()).unwrap())
        .unwrap()
        .clone();
    assert!(matches!(request.state, RequestState::Approved { .. }));
    // Its name stays taken until the approval expires: `dev` may come back before then.
    let (status, json) = world
        .env(DEV2, "POST", "/v1/requests", Some(pulumi()))
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{json}");
    assert!(
        json["message"]
            .as_str()
            .unwrap()
            .contains(&format!("in use, by request {id}")),
        "{json}"
    );

    // The environment is bob's now.
    let world = proxybox().await;
    let id = filled(&world).await;
    write(&world.policy)
        .replace_definitions(definitions(true, true), Via::AdminApi, None)
        .unwrap();
    assert!(world.kept().is_empty());
    assert!(!world.holds("user:alice", "temporary-pulumi"));
    assert!(!world.holds("user:bob", "temporary-pulumi"));
    forgotten(&world, &id, "environment-gone", None);
    let (status, _) = world
        .env(DEV, "GET", "/v1/secrets/temporary-pulumi", None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Definitions that keep it change nothing of it.
    let world = proxybox().await;
    let id = filled(&world).await;
    write(&world.policy)
        .replace_definitions(definitions(true, false), Via::AdminApi, None)
        .unwrap();
    assert_eq!(world.kept(), vec![id]);
    assert!(world.holds("user:alice", "temporary-pulumi"));
    assert_eq!(
        world
            .authorization(DEV, "api.pulumi.com")
            .await
            .unwrap()
            .as_deref(),
        Some("token pul-abc123")
    );
}

#[tokio::test]
async fn a_temporary_name_is_stored_by_no_owner() {
    let world = proxybox().await;
    let (status, json) = world
        .person(
            ALICES_LAPTOP,
            "PUT",
            "/v1/secrets/user:alice/temporary-pulumi",
            Some(json!({ "value": "pul-abc" })),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{json}");
    assert!(
        json["message"]
            .as_str()
            .unwrap()
            .contains("temporary secret's"),
        "{json}"
    );
    let (status, json) = world
        .person(
            ALICES_LAPTOP,
            "POST",
            "/v1/ssh-keys/user:alice/temporary-key",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{json}");
    assert!(
        read(&world.policy)
            .store()
            .owned_secrets()
            .unwrap()
            .is_empty()
    );
}

/// Takes `id`, alice's request from `environment` declaring `temporary-pulumi`, readable or
/// put into api.pulumi.com, made at `at`, and gives it `value`, to last from `at` to `until`,
/// straight through the state: so that its id is the one chosen, and its times too.
fn fill_as(
    world: &World,
    id: &str,
    environment: &str,
    readable: bool,
    value: &str,
    (at, until): (Timestamp, Timestamp),
) {
    let inject = if readable {
        Vec::new()
    } else {
        vec![
            mondenkind_core::Injection::from_parts(
                "api.pulumi.com",
                "Authorization",
                Some("token {value}"),
            )
            .unwrap(),
        ]
    };
    let mut items = vec![RequestedItem::TemporarySecret {
        secret: SecretName::new("temporary-pulumi").unwrap(),
        readable,
        inject,
    }];
    if !readable {
        items.insert(
            0,
            RequestedItem::Permission(mondenkind_core::Permission::domain(
                "api.pulumi.com".parse().unwrap(),
            )),
        );
    }
    let request = PermissionRequest::new(
        RequestId::new(id).unwrap(),
        EnvironmentId::new(environment).unwrap(),
        items,
        "pulumi up",
        Some(until.duration_since(at)),
        at,
    )
    .unwrap();
    let mut policy = write(&world.policy);
    policy.submit_request(request).unwrap();
    let secret = SecretRef::new(user("alice"), SecretName::new("temporary-pulumi").unwrap());
    let sealed = crate::secrets::test_vault().seal(&secret, value);
    policy
        .fill_temporary_secret(
            &RequestId::new(id).unwrap(),
            &alice(),
            at,
            until,
            sealed,
            Via::Tailnet,
        )
        .unwrap();
}

#[tokio::test]
async fn a_name_declared_again_before_the_old_value_is_deleted_brings_the_new_value_alone() {
    let world = proxybox().await;
    let now = Timestamp::now();
    // `dev`'s request `r2`, put into api.pulumi.com, ended a minute ago; no sweep has
    // deleted its value. Its id comes after the new one's, so that its value is the one
    // the store gives last.
    fill_as(
        &world,
        "r2",
        "dev",
        false,
        "pul-old",
        (
            now - SignedDuration::from_hours(1),
            now - SignedDuration::from_mins(1),
        ),
    );
    // Ended, it freed its name at once: `dev2`'s request `r1` declares it again, readable
    // this time, and is given another value.
    fill_as(
        &world,
        "r1",
        "dev2",
        true,
        "pul-new",
        (now, now + SignedDuration::from_hours(1)),
    );
    assert_eq!(world.kept(), vec!["r1".to_owned(), "r2".to_owned()]);

    // The owner's secret of that name is the new value, readable as the new request says.
    let (status, json) = world
        .env(DEV2, "GET", "/v1/secrets/temporary-pulumi", None)
        .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["value"], "pul-new");
    // Nothing of the old request is used where it was.
    let (status, _) = world
        .env(DEV, "GET", "/v1/secrets/temporary-pulumi", None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(world.authorization(DEV, "api.pulumi.com").await.is_err());
    // The sweep deletes the old value, and the new one stays.
    write(&world.policy).forget_ended_temporary_secrets(Timestamp::now());
    assert_eq!(world.kept(), vec!["r1".to_owned()]);
    forgotten(&world, "r2", "expired", None);
}

#[tokio::test]
async fn an_environment_that_comes_back_takes_no_other_environment_s_value() {
    // Its request approved: the value goes with the environment, and the name stays the
    // request's until it expires, so that nothing else's value is there for it to take.
    let world = proxybox().await;
    let id = filled(&world).await;
    write(&world.policy)
        .replace_definitions(definitions(false, false), Via::AdminApi, None)
        .unwrap();
    assert!(world.kept().is_empty());
    let (status, json) = world
        .env(DEV2, "POST", "/v1/requests", Some(readable_pulumi()))
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{json}");
    assert!(
        json["message"]
            .as_str()
            .unwrap()
            .contains(&format!("in use, by request {id}")),
        "{json}"
    );
    write(&world.policy)
        .replace_definitions(definitions(true, false), Via::AdminApi, None)
        .unwrap();
    // Back, `dev` holds its approval again, and has no value from it nor from anywhere.
    assert!(!world.holds("user:alice", "temporary-pulumi"));
    let (_, listed) = world.env(DEV, "GET", "/v1/secrets", None).await;
    assert_eq!(listed, json!([]));
    let (status, _) = world
        .env(DEV, "GET", "/v1/secrets/temporary-pulumi", None)
        .await;
    assert_ne!(status, StatusCode::OK);
    assert!(!matches!(
        world.authorization(DEV, "api.pulumi.com").await,
        Ok(Some(ref value)) if value.starts_with("token pul")
    ));
    let (_, listed) = world.env(DEV2, "GET", "/v1/secrets", None).await;
    assert_eq!(listed, json!([]));

    // Its request waiting: the name stays the request's while it waits, and the value given
    // once the environment is back is its own, for it alone.
    let world = proxybox().await;
    let id = world.declare(DEV, pulumi()).await;
    write(&world.policy)
        .replace_definitions(definitions(false, false), Via::AdminApi, None)
        .unwrap();
    let (status, json) = world
        .env(DEV2, "POST", "/v1/requests", Some(readable_pulumi()))
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{json}");
    assert!(
        json["message"]
            .as_str()
            .unwrap()
            .contains(&format!("in use, by request {id}")),
        "{json}"
    );
    write(&world.policy)
        .replace_definitions(definitions(true, false), Via::AdminApi, None)
        .unwrap();
    world.fill(&id, "pul-dev").await;
    assert_eq!(
        world
            .authorization(DEV, "api.pulumi.com")
            .await
            .unwrap()
            .as_deref(),
        Some("token pul-dev")
    );
    let (_, listed) = world.env(DEV2, "GET", "/v1/secrets", None).await;
    assert_eq!(listed, json!([]));
    let (status, _) = world
        .env(DEV2, "GET", "/v1/secrets/temporary-pulumi", None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// `temporary-pulumi`, read by the environment, for 1h.
fn readable_pulumi() -> Value {
    json!({
        "items": [{ "temporary_secret": { "name": "temporary-pulumi", "readable": true } }],
        "reason": "mine now",
        "requested_for": "1h",
    })
}
