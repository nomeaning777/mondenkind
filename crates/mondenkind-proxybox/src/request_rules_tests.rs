//! Request rules as the proxies apply them: which connections are looked into because of a
//! rule, what a rule makes of a request's head and body, enforcing and observing, the turns
//! bodies take, and the tunnels cut when a rule comes to apply to them.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use hickory_proto::rr::RecordType;
use http::StatusCode;
use jiff::Timestamp;
use mondenkind_core::EnvironmentId;
use mondenkind_http::{
    ConnectHandler, Connection, HeldWithBody, RequestHandler, Target, TargetKind, UpgradeAsked,
};
use mondenkind_store::{Definitions, Via};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};

use crate::definitions::DefinitionsFile;
use crate::env_log::{EnvLog, Outcome};
use crate::http::{Dial, PolicyConnectHandler, PolicyRequestHandler};
use crate::inspect::BodySlots;
use crate::request_rules::Judging;
use crate::resolve::tests::{FakeResolver, a, answer};
use crate::state::{SharedPolicy, read, shared_in_memory_with, write};

const DEV: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 5);
const OTHER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 6);
const PUBLIC: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);

/// alice owns `dev`, bob `other`; both reach the services' hosts by `domains` alone, and
/// `db.example.net` over raw TCP. The rules are for alice's environments: OpenAI's hosts
/// enforced, Anthropic's (and the database, `anthropic` says) as `anthropic_mode` says.
fn written(anthropic_mode: &str) -> String {
    format!(
        r#"
[permission_sets.ai]
domains = ["api.openai.com", "chatgpt.com", "api.anthropic.com"]
tcp = [{{ domain = "db.example.net", ports = [5432] }}]

[users.alice]
permission_sets = ["ai"]

[users.bob]
permission_sets = ["ai"]

[environments.dev]
owner = "user:alice"
addresses = ["10.0.0.5/32"]

[environments.other]
owner = "user:bob"
addresses = ["10.0.0.6/32"]

[[request_rules]]
name = "openai"
hosts = ["api.openai.com", "chatgpt.com", "db.example.net"]
inspect = "builtin:openai"
mode = "enforce"
owners = ["user:alice"]
max_body = "64KiB"

[[request_rules]]
name = "anthropic"
hosts = ["api.anthropic.com"]
inspect = "builtin:anthropic"
mode = "{anthropic_mode}"
owners = ["user:alice"]
"#
    )
}

fn definitions(anthropic_mode: &str) -> Definitions {
    DefinitionsFile::parse(&written(anthropic_mode))
        .unwrap()
        .into_definitions()
        .unwrap()
}

fn policy(anthropic_mode: &str) -> SharedPolicy {
    let definitions = definitions(anthropic_mode);
    shared_in_memory_with(definitions.policy().unwrap(), definitions)
}

fn dev() -> EnvironmentId {
    EnvironmentId::new("dev").unwrap()
}

fn peer(address: Ipv4Addr) -> SocketAddr {
    SocketAddr::from((address, 40000))
}

fn target(peer_address: Ipv4Addr, host: &str, port: u16) -> Target {
    Target {
        peer: peer(peer_address),
        host: host.to_owned(),
        port,
        kind: TargetKind::Tunnel,
        egress: None,
    }
}

fn parts(method: &str, path: &str, headers: &[(&str, &str)]) -> http::request::Parts {
    let mut builder = http::Request::builder().method(method).uri(path);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    builder.body(()).unwrap().into_parts().0
}

/// Every connection goes to the listener.
struct ToListener(SocketAddr);

impl Dial for ToListener {
    fn dial(
        &self,
        _address: SocketAddr,
    ) -> impl Future<Output = std::io::Result<TcpStream>> + Send {
        TcpStream::connect(self.0)
    }
}

/// A connect handler on `policy`, whose names resolve to a public address and whose
/// connections go to the listener it gives; looking into connections when `tls` says so.
async fn connect_handler(
    policy: &SharedPolicy,
    name: &str,
    log: &Arc<EnvLog>,
    tls: bool,
) -> (PolicyConnectHandler<FakeResolver, ToListener>, TcpListener) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let resolver = FakeResolver::new([(
        RecordType::A,
        Ok(answer(vec![a(&format!("{name}."), PUBLIC)])),
    )]);
    let handler = PolicyConnectHandler::with_dial(
        policy.clone(),
        resolver,
        ToListener(listener.local_addr().unwrap()),
    )
    .with_env_log(log.clone());
    let handler = if tls {
        let tls = Arc::new(mondenkind_tls::Authority::ephemeral().unwrap())
            .server_config()
            .unwrap();
        handler.with_tls(tls, Arc::new(crate::github::tests::test_minter()))
    } else {
        handler
    };
    (handler, listener)
}

fn requests(policy: &SharedPolicy, log: &Arc<EnvLog>) -> PolicyRequestHandler {
    PolicyRequestHandler::new(
        policy.clone(),
        Arc::new(crate::github::tests::test_minter()),
    )
    .with_env_log(log.clone())
}

/// How many times `rule` noted something it would refuse of a request to `host`.
fn observed(policy: &SharedPolicy, rule: &str, host: &str) -> u64 {
    let (audit, store) = {
        let policy = read(policy);
        (policy.audit().clone(), policy.store().clone())
    };
    audit.flush().unwrap();
    store
        .audit_since(Timestamp::now() - jiff::SignedDuration::from_hours(1), None)
        .unwrap()
        .into_iter()
        .filter(|event| {
            event.kind == "request_rule.observed"
                && event.subject.as_deref() == Some(rule)
                && event.detail["host"] == host
        })
        .map(|event| event.count)
        .sum()
}

fn refused(log: &EnvLog) -> Vec<crate::env_log::Entry> {
    log.entries(&dev(), None)
        .into_iter()
        .filter(|entry| entry.outcome == Outcome::Refused)
        .collect()
}

/// How many requests to `host` the environment's log has as allowed.
fn allowed(log: &EnvLog, host: &str) -> u64 {
    log.entries(&dev(), None)
        .into_iter()
        .filter(|entry| entry.outcome == Outcome::Allowed && entry.target.starts_with(host))
        .map(|entry| entry.count)
        .sum()
}

#[tokio::test]
async fn a_request_whose_body_is_refused_is_noted_as_refused_alone() {
    let policy = policy("observe");
    let log = Arc::new(EnvLog::new());
    let handler = requests(&policy, &log);
    let dev_peer = peer(DEV);
    let body = |json: &'static [u8]| Bytes::from_static(json);

    // Refused for its body: not allowed as well.
    let mut request = parts("POST", "/v1/responses", &[("content-length", "40")]);
    handler
        .inspect(dev_peer, "api.openai.com", &mut request)
        .await
        .unwrap();
    assert_eq!(allowed(&log, "api.openai.com"), 0);
    handler
        .inspect_body(
            dev_peer,
            "api.openai.com",
            &request,
            &body(br#"{"tools":[{"type":"web_search"}]}"#),
        )
        .await
        .unwrap_err();
    handler
        .body_too_large(dev_peer, "api.openai.com", &request, 64 << 10)
        .await
        .unwrap_err();
    assert_eq!(allowed(&log, "api.openai.com"), 0);
    assert_eq!(refused(&log).len(), 2, "{:?}", refused(&log));

    // Allowed once its body passes; a request whose body is not read, as it is let through.
    handler
        .inspect_body(
            dev_peer,
            "api.openai.com",
            &request,
            &body(br#"{"tools":[{"type":"function","name":"f"}]}"#),
        )
        .await
        .unwrap();
    assert_eq!(allowed(&log, "api.openai.com"), 1);
    let mut head = parts("GET", "/v1/models", &[]);
    handler
        .inspect(dev_peer, "api.openai.com", &mut head)
        .await
        .unwrap();
    assert_eq!(allowed(&log, "api.openai.com"), 2);
    // An observing rule's body over its limit goes on unseen: allowed.
    let mut request = parts("POST", "/v1/messages", &[]);
    handler
        .inspect(dev_peer, "api.anthropic.com", &mut request)
        .await
        .unwrap();
    assert_eq!(allowed(&log, "api.anthropic.com"), 0);
    handler
        .body_too_large(dev_peer, "api.anthropic.com", &request, 32 << 20)
        .await
        .unwrap();
    assert_eq!(allowed(&log, "api.anthropic.com"), 1);
}

#[tokio::test]
async fn nothing_of_a_body_is_recorded_but_the_names_of_its_tool_types() {
    let policy = policy("observe");
    let log = Arc::new(EnvLog::new());
    let handler = requests(&policy, &log);
    let dev_peer = peer(DEV);
    let secret = "sk-secret-value";
    for (host, path, json) in [
        // Enforced: the answer, the environment's log, ProxyBox's log.
        (
            "api.openai.com",
            "/v1/responses",
            format!(r#"{{"tools":"{secret}"}}"#),
        ),
        (
            "api.openai.com",
            "/v1/responses",
            format!(r#"{{"tools":[{{"type":"{secret} tool"}}]}}"#),
        ),
        (
            "api.openai.com",
            "/v1/chat/completions",
            format!(r#"{{"model":"{secret}:search","messages":[]}}"#),
        ),
        // Observed: the audit trail.
        (
            "api.anthropic.com",
            "/v1/messages",
            format!(r#"{{"system":["{secret}"]}}"#),
        ),
        (
            "api.anthropic.com",
            "/v1/messages",
            format!(r#"{{"tools":[{{"type":"web_fetch_{secret}!"}}]}}"#),
        ),
    ] {
        let mut request = parts("POST", path, &[]);
        handler.inspect(dev_peer, host, &mut request).await.unwrap();
        let judged = handler
            .inspect_body(dev_peer, host, &request, &Bytes::from(json.clone()))
            .await;
        if let Err(rejection) = judged {
            assert!(
                !rejection.reason.contains("secret"),
                "{json}: {}",
                rejection.reason
            );
        }
    }
    for entry in log.entries(&dev(), None) {
        assert!(!format!("{entry:?}").contains("secret"), "{entry:?}");
    }
    let (audit, store) = {
        let policy = read(&policy);
        (policy.audit().clone(), policy.store().clone())
    };
    audit.flush().unwrap();
    let events = store
        .audit_since(Timestamp::now() - jiff::SignedDuration::from_hours(1), None)
        .unwrap();
    let observed: Vec<_> = events
        .iter()
        .filter(|event| event.kind == "request_rule.observed")
        .collect();
    assert_eq!(observed.len(), 2, "{observed:?}");
    for event in &observed {
        assert!(!format!("{event:?}").contains("secret"), "{event:?}");
    }
    assert!(
        observed.iter().any(|event| event.detail["reason"]
            == "(a type ProxyBox does not show) has Anthropic fetch pages itself"),
        "{observed:?}"
    );
}

#[tokio::test]
async fn a_rule_has_the_connections_it_covers_looked_into_whatever_grants_them() {
    let policy = policy("observe");
    let log = Arc::new(EnvLog::new());

    // Without interception, an enforcing rule's host is not reached at all...
    let (handler, _listener) = connect_handler(&policy, "api.anthropic.com", &log, false).await;
    let rejection = handler
        .connect(target(DEV, "api.openai.com", 443))
        .await
        .unwrap_err();
    assert_eq!(rejection.status, StatusCode::FORBIDDEN);
    assert!(
        rejection.reason.contains("request rule openai"),
        "{}",
        rejection.reason
    );
    let entries = refused(&log);
    assert!(
        entries.iter().any(
            |entry| entry.reason.contains("interception is not configured")
                && entry.advice.is_some()
        ),
        "{entries:?}"
    );
    // ...and an observing one's is, unseen, and noted.
    let connection = handler
        .connect(target(DEV, "api.anthropic.com", 443))
        .await
        .unwrap();
    assert!(
        matches!(connection, Connection::Tunnel(_)),
        "{connection:?}"
    );
    assert_eq!(observed(&policy, "anthropic", "api.anthropic.com"), 1);
    // Nor does a tcp grant get past an enforcing rule.
    let rejection = handler
        .connect(target(DEV, "db.example.net", 5432))
        .await
        .unwrap_err();
    assert_eq!(rejection.status, StatusCode::FORBIDDEN);

    // With interception, both are looked into, though `domains` grants them...
    let (handler, _listener) = connect_handler(&policy, "api.anthropic.com", &log, true).await;
    for host in ["api.openai.com", "chatgpt.com", "api.anthropic.com"] {
        let connection = handler.connect(target(DEV, host, 443)).await.unwrap();
        assert!(
            matches!(connection, Connection::Intercept { .. }),
            "{host}: {connection:?}"
        );
    }
    // ...by name alone: an enforcing rule's host is not reached by address.
    let mut by_address = target(DEV, &PUBLIC.to_string(), 443);
    by_address.kind = TargetKind::Tunnel;
    assert!(handler.connect(by_address).await.is_err());
    // Another owner's environment is no rule's: tunnelled, as ever.
    let connection = handler
        .connect(target(OTHER, "api.anthropic.com", 443))
        .await
        .unwrap();
    assert!(
        matches!(connection, Connection::Tunnel(_)),
        "{connection:?}"
    );
}

#[tokio::test]
async fn an_enforcing_rule_refuses_switches_unlisted_paths_and_what_reaches_out() {
    let policy = policy("observe");
    let log = Arc::new(EnvLog::new());
    let handler = requests(&policy, &log);
    let dev_peer = peer(DEV);

    // A WebSocket: 426, for Codex to go on over HTTPS.
    let mut request = parts("GET", "/backend-api/codex/responses", &[]);
    request
        .extensions
        .insert(UpgradeAsked("websocket".to_owned()));
    let rejection = handler
        .inspect(dev_peer, "chatgpt.com", &mut request)
        .await
        .unwrap_err();
    assert_eq!(rejection.status, StatusCode::UPGRADE_REQUIRED);

    // A path the inspector does not list, and a feature it refuses.
    for (method, path) in [
        ("GET", "/v1/files"),
        ("GET", "/backend-api/wham/remote/control/server"),
    ] {
        let mut request = parts(method, path, &[]);
        let host = if path.starts_with("/v1") {
            "api.openai.com"
        } else {
            "chatgpt.com"
        };
        let rejection = handler
            .inspect(dev_peer, host, &mut request)
            .await
            .unwrap_err();
        assert_eq!(rejection.status, StatusCode::FORBIDDEN, "{path}");
        assert!(
            rejection.reason.contains("request rule openai"),
            "{}",
            rejection.reason
        );
    }
    // A listed head goes through, its body unread.
    let mut request = parts("GET", "/v1/models", &[]);
    let inspection = handler
        .inspect(dev_peer, "api.openai.com", &mut request)
        .await
        .unwrap();
    assert_eq!(inspection.request_body, None);

    // A body to judge is read, up to the rule's limit, with a turn held for it.
    let mut request = parts(
        "POST",
        "/v1/responses",
        &[("content-type", "application/json")],
    );
    let inspection = handler
        .inspect(dev_peer, "api.openai.com", &mut request)
        .await
        .unwrap();
    assert_eq!(inspection.request_body, Some(64 << 10));
    assert!(request.extensions.get::<Judging>().is_some());
    assert!(request.extensions.get::<HeldWithBody>().is_some());
    handler
        .inspect_body(
            dev_peer,
            "api.openai.com",
            &request,
            &Bytes::from_static(
                br#"{"model":"m","input":"hi","tools":[{"type":"function","name":"f"},{"type":"web_search","external_web_access":false}]}"#,
            ),
        )
        .await
        .unwrap();
    let rejection = handler
        .inspect_body(
            dev_peer,
            "api.openai.com",
            &request,
            &Bytes::from_static(br#"{"model":"m","input":"hi","tools":[{"type":"web_search"}]}"#),
        )
        .await
        .unwrap_err();
    assert_eq!(rejection.status, StatusCode::FORBIDDEN);
    assert!(
        rejection.reason.contains("external_web_access"),
        "{}",
        rejection.reason
    );
    // What could not be judged is refused too.
    let rejection = handler
        .inspect_body(
            dev_peer,
            "api.openai.com",
            &request,
            &Bytes::from_static(b"{"),
        )
        .await
        .unwrap_err();
    assert_eq!(rejection.status, StatusCode::BAD_REQUEST);
    let rejection = handler
        .body_too_large(dev_peer, "api.openai.com", &request, 64 << 10)
        .await
        .unwrap_err();
    assert_eq!(rejection.status, StatusCode::PAYLOAD_TOO_LARGE);
    // A body of unknown length takes the one turn for large ones: given back with it.
    drop(request);
    let mut coded = parts("POST", "/v1/responses", &[("content-encoding", "br")]);
    handler
        .inspect(dev_peer, "api.openai.com", &mut coded)
        .await
        .unwrap();
    let rejection = handler
        .inspect_body(
            dev_peer,
            "api.openai.com",
            &coded,
            &Bytes::from_static(b"x"),
        )
        .await
        .unwrap_err();
    assert_eq!(rejection.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    // A body said to be over the limit is refused before it is read.
    let mut long = parts("POST", "/v1/responses", &[("content-length", "1000000")]);
    let rejection = handler
        .inspect(dev_peer, "api.openai.com", &mut long)
        .await
        .unwrap_err();
    assert_eq!(rejection.status, StatusCode::PAYLOAD_TOO_LARGE);

    // Every refusal is in the environment's log, with what to do about it.
    let entries = refused(&log);
    assert!(entries.len() >= 6, "{entries:?}");
    assert!(
        entries.iter().all(|entry| entry.advice.is_some()),
        "{entries:?}"
    );

    // Another owner's environment is no rule's.
    let mut request = parts("GET", "/v1/files", &[]);
    let inspection = handler
        .inspect(peer(OTHER), "api.openai.com", &mut request)
        .await
        .unwrap();
    assert_eq!(inspection.request_body, None);
}

#[tokio::test]
async fn an_observing_rule_notes_what_it_would_refuse_and_lets_it_through() {
    let policy = policy("observe");
    let log = Arc::new(EnvLog::new());
    let handler = requests(&policy, &log);
    let dev_peer = peer(DEV);

    // A switch is refused, observing too: the client goes on over HTTPS.
    let mut request = parts("GET", "/v1/messages", &[]);
    request
        .extensions
        .insert(UpgradeAsked("websocket".to_owned()));
    assert_eq!(
        handler
            .inspect(dev_peer, "api.anthropic.com", &mut request)
            .await
            .unwrap_err()
            .status,
        StatusCode::UPGRADE_REQUIRED
    );

    // An unlisted path goes through, noted.
    let mut request = parts("GET", "/v1/files", &[]);
    handler
        .inspect(dev_peer, "api.anthropic.com", &mut request)
        .await
        .unwrap();
    assert_eq!(observed(&policy, "anthropic", "api.anthropic.com"), 1);

    // So does a body with a tool that fetches pages, and one too large to read.
    let mut request = parts("POST", "/v1/messages", &[]);
    let inspection = handler
        .inspect(dev_peer, "api.anthropic.com", &mut request)
        .await
        .unwrap();
    assert_eq!(inspection.request_body, Some(32 << 20));
    handler
        .inspect_body(
            dev_peer,
            "api.anthropic.com",
            &request,
            &Bytes::from_static(
                br#"{"model":"m","messages":[],"tools":[{"type":"web_fetch_20250910","name":"web_fetch"}]}"#,
            ),
        )
        .await
        .unwrap();
    handler
        .body_too_large(dev_peer, "api.anthropic.com", &request, 32 << 20)
        .await
        .unwrap();
    assert_eq!(observed(&policy, "anthropic", "api.anthropic.com"), 3);
    // Nothing was refused, so the environment's log has nothing refused.
    assert!(
        refused(&log)
            .iter()
            .all(|entry| entry.what == crate::env_log::What::Upgrade),
        "{:?}",
        refused(&log)
    );
}

#[tokio::test]
async fn bodies_wait_their_turn_enforced_and_go_unjudged_observed() {
    let policy = policy("observe");
    let log = Arc::new(EnvLog::new());
    // No turn is ever free.
    let handler = requests(&policy, &log).with_body_slots(Arc::new(BodySlots::new(
        0,
        0,
        Duration::from_millis(20),
    )));
    let dev_peer = peer(DEV);

    let mut request = parts("POST", "/v1/responses", &[("content-length", "10")]);
    let rejection = handler
        .inspect(dev_peer, "api.openai.com", &mut request)
        .await
        .unwrap_err();
    assert_eq!(rejection.status, StatusCode::SERVICE_UNAVAILABLE);

    let mut request = parts("POST", "/v1/messages", &[("content-length", "10")]);
    let inspection = handler
        .inspect(dev_peer, "api.anthropic.com", &mut request)
        .await
        .unwrap();
    assert_eq!(inspection.request_body, None);
    assert!(request.extensions.get::<Judging>().is_none());
    assert_eq!(observed(&policy, "anthropic", "api.anthropic.com"), 1);
}

#[tokio::test]
async fn a_small_body_that_decompresses_large_takes_a_large_turn_too() {
    use std::io::Write;
    let json = format!(
        r#"{{"model":"m","messages":[{{"role":"user","content":"{}"}}],"tools":[]}}"#,
        "a".repeat(2 * 1024 * 1024)
    );
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(json.as_bytes()).unwrap();
    let gzipped = Bytes::from(encoder.finish().unwrap());
    let length = gzipped.len().to_string();
    assert!(gzipped.len() < 64 << 10);
    let dev_peer = peer(DEV);

    for mode in ["enforce", "observe"] {
        let policy = policy(mode);
        let log = Arc::new(EnvLog::new());
        let slots = Arc::new(BodySlots::new(4, 1, Duration::from_millis(50)));
        let handler = requests(&policy, &log).with_body_slots(slots.clone());
        let send = async |handler: &PolicyRequestHandler| {
            let mut request = parts(
                "POST",
                "/v1/messages",
                &[("content-length", &length), ("content-encoding", "gzip")],
            );
            handler
                .inspect(dev_peer, "api.anthropic.com", &mut request)
                .await
                .unwrap();
            handler
                .inspect_body(dev_peer, "api.anthropic.com", &request, &gzipped)
                .await
        };

        // The one large turn taken: enforced, it is waited for, and the request refused when
        // it does not come; observed, the body goes on unjudged, noted.
        let held = slots.now(None).unwrap();
        let judged = send(&handler).await;
        if mode == "enforce" {
            assert_eq!(judged.unwrap_err().status, StatusCode::SERVICE_UNAVAILABLE);
        } else {
            judged.unwrap();
            assert_eq!(observed(&policy, "anthropic", "api.anthropic.com"), 1);
        }
        // Free: taken while the body is judged, and given back.
        drop(held);
        send(&handler).await.unwrap();
        assert!(
            slots.now(None).is_some(),
            "{mode}: the large turn was not given back"
        );
    }
}

/// A small body, gzipped, that decompresses to more than a small body's turn is for.
fn gzipped_large_messages() -> Bytes {
    use std::io::Write;
    let json = format!(
        r#"{{"model":"m","messages":[{{"role":"user","content":"{}"}}],"tools":[]}}"#,
        "a".repeat(2 * 1024 * 1024)
    );
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(json.as_bytes()).unwrap();
    Bytes::from(encoder.finish().unwrap())
}

/// A request to Anthropic's messages from alice's environment, of `body`, gzipped when
/// `gzipped` says so: what the rules make of its head, then of its body.
async fn send_messages(
    handler: &PolicyRequestHandler,
    body: &Bytes,
    gzipped: bool,
) -> Result<(), StatusCode> {
    let length = body.len().to_string();
    let mut headers = vec![("content-length", length.as_str())];
    if gzipped {
        headers.push(("content-encoding", "gzip"));
    }
    let mut request = parts("POST", "/v1/messages", &headers);
    handler
        .inspect(peer(DEV), "api.anthropic.com", &mut request)
        .await
        .map_err(|rejection| rejection.status)?;
    handler
        .inspect_body(peer(DEV), "api.anthropic.com", &request, body)
        .await
        .map_err(|rejection| rejection.status)
}

#[tokio::test(flavor = "multi_thread")]
async fn few_bodies_wait_for_a_large_turn_and_the_small_turns_are_left_to_others() {
    let gzipped = gzipped_large_messages();
    let plain = Bytes::from_static(br#"{"model":"m","messages":[],"tools":[]}"#);
    let policy = policy("enforce");
    let log = Arc::new(EnvLog::new());
    // Four small turns: two of the bodies holding them may wait for the large one.
    let slots = Arc::new(BodySlots::new(4, 1, Duration::from_secs(10)));
    let handler = requests(&policy, &log).with_body_slots(slots.clone());
    let held = slots.now(None).unwrap();
    let waiting: Vec<_> = (0..2)
        .map(|_| {
            let (handler, gzipped) = (handler.clone(), gzipped.clone());
            tokio::spawn(async move { send_messages(&handler, &gzipped, true).await })
        })
        .collect();
    tokio::time::timeout(Duration::from_secs(5), async {
        while slots.free_to_wait() > 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the two did not come to wait");

    // A third does not wait, and is refused as when the turn did not come; a body that needs
    // no more than its small turn goes on.
    let started = std::time::Instant::now();
    assert_eq!(
        send_messages(&handler, &gzipped, true).await,
        Err(StatusCode::SERVICE_UNAVAILABLE)
    );
    assert!(started.elapsed() < Duration::from_secs(5));
    send_messages(&handler, &plain, false).await.unwrap();
    // The two that wait are judged once the turn is free.
    drop(held);
    for waited in waiting {
        waited.await.unwrap().unwrap();
    }
}

/// Two rules that enforce for Anthropic's host, each reading bodies as far as a limit of its
/// own: the body is judged twice.
fn two_anthropic_rules() -> SharedPolicy {
    let definitions = DefinitionsFile::parse(
        r#"
[permission_sets.ai]
domains = ["api.anthropic.com"]
[users.alice]
permission_sets = ["ai"]
[environments.dev]
owner = "user:alice"
addresses = ["10.0.0.5/32"]
[[request_rules]]
name = "anthropic"
hosts = ["api.anthropic.com"]
inspect = "builtin:anthropic"
mode = "enforce"
[[request_rules]]
name = "anthropic-8mib"
hosts = ["api.anthropic.com"]
inspect = "builtin:anthropic"
mode = "enforce"
max_body = "8MiB"
"#,
    )
    .unwrap()
    .into_definitions()
    .unwrap();
    shared_in_memory_with(definitions.policy().unwrap(), definitions)
}

#[tokio::test]
async fn a_request_waits_for_its_turns_once_however_many_rules_judge_it() {
    let policy = two_anthropic_rules();
    let log = Arc::new(EnvLog::new());
    let wait = Duration::from_secs(1);
    let slots = Arc::new(BodySlots::new(4, 1, wait));
    let handler = requests(&policy, &log).with_body_slots(slots.clone());
    let gzipped = gzipped_large_messages();

    // Each rule reads the body as far as its own limit, and both need the large turn: the
    // request waits for it as long as the slots say, not as long for each.
    let held = slots.now(None).unwrap();
    let started = std::time::Instant::now();
    assert_eq!(
        send_messages(&handler, &gzipped, true).await,
        Err(StatusCode::SERVICE_UNAVAILABLE)
    );
    let waited = started.elapsed();
    assert!(waited >= wait, "{waited:?}");
    assert!(waited < wait * 3 / 2, "{waited:?}");
    // Taken once, it is held for both, and given back after.
    drop(held);
    send_messages(&handler, &gzipped, true).await.unwrap();
    assert!(slots.now(None).is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_the_large_turn_did_not_come_for_does_not_wait_for_it_again() {
    let policy = two_anthropic_rules();
    let log = Arc::new(EnvLog::new());
    let wait = Duration::from_secs(5);
    // Two small turns: one body of them may wait for the large turn, and one does.
    let slots = Arc::new(BodySlots::new(2, 1, wait));
    let handler = requests(&policy, &log).with_body_slots(slots.clone());
    let gzipped = gzipped_large_messages();
    let _held = slots.now(None).unwrap();
    let place = slots.place_to_wait().unwrap();

    // The first rule finds no turn, and no place to wait for one: the request is refused.
    // The place comes free before the second rule judges the body; it does not wait in it.
    let started = std::time::Instant::now();
    let sent = tokio::spawn({
        let (handler, gzipped) = (handler.clone(), gzipped.clone());
        async move { send_messages(&handler, &gzipped, true).await }
    });
    tokio::time::timeout(Duration::from_secs(5), async {
        while refused(&log).is_empty() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the first rule did not refuse the request");
    drop(place);
    assert_eq!(sent.await.unwrap(), Err(StatusCode::SERVICE_UNAVAILABLE));
    let waited = started.elapsed();
    assert!(waited < wait / 2, "{waited:?}");
    assert_eq!(slots.free_to_wait(), 1);
}

#[tokio::test]
async fn tunnels_are_cut_once_a_rule_comes_to_apply_to_them() {
    let policy = policy("observe");
    let log = Arc::new(EnvLog::new());
    let (handler, listener) = connect_handler(&policy, "api.anthropic.com", &log, false).await;
    tokio::spawn(crate::request_rules::cut_tunnels_as_rules_change(
        policy.clone(),
        handler.tunnels().clone(),
    ));
    let mut ruled = handler
        .connect(target(DEV, "api.anthropic.com", 443))
        .await
        .unwrap()
        .tunnel()
        .unwrap();
    let (_ruled_far, _) = listener.accept().await.unwrap();
    let mut free = handler
        .connect(target(OTHER, "api.anthropic.com", 443))
        .await
        .unwrap()
        .tunnel()
        .unwrap();
    let (_free_far, _) = listener.accept().await.unwrap();
    assert_eq!(handler.tunnels().len(), 2);

    // The definitions change, and the rule enforces: alice's tunnel is cut, bob's not.
    write(&policy)
        .replace_definitions(definitions("enforce"), Via::AdminApi, None)
        .unwrap();
    let mut buf = [0; 1];
    let read = tokio::time::timeout(Duration::from_secs(5), ruled.read(&mut buf))
        .await
        .expect("the tunnel was not cut");
    assert!(read.is_err(), "{read:?}");
    assert!(
        tokio::time::timeout(Duration::from_millis(100), free.read(&mut buf))
            .await
            .is_err(),
        "bob's tunnel ended"
    );
    drop(ruled);
    assert_eq!(handler.tunnels().len(), 1);
}

/// Connects to the listener, the definitions replaced first: as they would be while a
/// tunnel decided on under the old ones is being made.
struct ReplacingDial {
    to: SocketAddr,
    policy: SharedPolicy,
    definitions: std::sync::Mutex<Option<Definitions>>,
}

impl Dial for ReplacingDial {
    fn dial(
        &self,
        _address: SocketAddr,
    ) -> impl Future<Output = std::io::Result<TcpStream>> + Send {
        if let Some(definitions) = self.definitions.lock().unwrap().take() {
            write(&self.policy)
                .replace_definitions(definitions, Via::AdminApi, None)
                .unwrap();
        }
        TcpStream::connect(self.to)
    }
}

#[tokio::test]
async fn a_tunnel_whose_rules_change_while_it_is_made_is_refused_for_the_client_to_connect_again() {
    let policy = policy("off");
    let log = Arc::new(EnvLog::new());
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let resolver = FakeResolver::new([(
        RecordType::A,
        Ok(answer(vec![a("api.anthropic.com.", PUBLIC)])),
    )]);
    let handler = PolicyConnectHandler::with_dial(
        policy.clone(),
        resolver,
        ReplacingDial {
            to: listener.local_addr().unwrap(),
            policy: policy.clone(),
            definitions: std::sync::Mutex::new(Some(definitions("observe"))),
        },
    )
    .with_env_log(log.clone());
    // Decided on with no rule, as a tunnel; by the time it is open, a rule observes the host.
    let rejection = handler
        .connect(target(DEV, "api.anthropic.com", 443))
        .await
        .unwrap_err();
    assert_eq!(rejection.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        rejection.reason.contains("connect again"),
        "{}",
        rejection.reason
    );
    assert!(handler.tunnels().is_empty());
    // Connecting again, it is decided under the rule: let through unseen, and noted.
    let tunnel = handler
        .connect(target(DEV, "api.anthropic.com", 443))
        .await
        .unwrap();
    assert!(matches!(tunnel, Connection::Tunnel(_)), "{tunnel:?}");
    assert_eq!(observed(&policy, "anthropic", "api.anthropic.com"), 1);
    assert_eq!(handler.tunnels().len(), 1);
}

#[tokio::test]
async fn tunnels_are_kept_as_the_rules_they_were_decided_under_say() {
    let tunnels = Arc::new(crate::request_rules::Tunnels::default());
    let name = |host: &str| mondenkind_core::DomainName::parse(host).unwrap();
    let other = EnvironmentId::new("other").unwrap();
    let stream = || tokio::io::duplex(8).0;

    // The rule observes alice's: one decided on as unseen by it is kept, one decided on
    // without it is not; bob's has no rule.
    let policy = policy("observe");
    let open = |environment: &EnvironmentId, ruled| {
        tunnels
            .open(
                &policy,
                environment.clone(),
                name("api.anthropic.com"),
                ruled,
                stream(),
            )
            .is_some()
    };
    assert!(open(&dev(), true));
    assert!(!open(&dev(), false));
    assert!(open(&other, false));
    // Enforcing, it keeps none of alice's.
    write(&policy)
        .replace_definitions(definitions("enforce"), Via::AdminApi, None)
        .unwrap();
    assert!(!open(&dev(), true));
    assert!(tunnels.is_empty());

    // A switched connection no rule applies to lasts until one does.
    let policy = self::policy("off");
    let mut switched = tunnels.switched(&policy, dev(), name("api.anthropic.com"));
    assert!(
        tokio::time::timeout(Duration::from_millis(50), &mut switched)
            .await
            .is_err()
    );
    assert_eq!(tunnels.len(), 1);
    write(&policy)
        .replace_definitions(definitions("observe"), Via::AdminApi, None)
        .unwrap();
    assert_eq!(tunnels.cut_ruled(&read(&policy)), 1);
    tokio::time::timeout(Duration::from_secs(1), &mut switched)
        .await
        .expect("the switched connection was not cut");
    drop(switched);
    assert!(tunnels.is_empty());
    // One a rule applies to already, having come to since the switch was asked for, ends
    // at once.
    tokio::time::timeout(
        Duration::from_secs(1),
        tunnels.switched(&policy, dev(), name("api.anthropic.com")),
    )
    .await
    .expect("the switched connection was not cut at once");
    assert!(tunnels.is_empty());
}

#[test]
fn rules_apply_by_owner_and_host_and_not_when_off() {
    let policy = policy("off");
    let policy = read(&policy);
    let applying = |environment: &str, host: &str| {
        crate::request_rules::Applying::of(
            &policy,
            &EnvironmentId::new(environment).unwrap(),
            &mondenkind_core::DomainName::parse(host).unwrap(),
        )
    };
    assert_eq!(applying("dev", "api.openai.com").names(), "openai");
    assert!(applying("dev", "api.openai.com").enforced());
    assert!(applying("dev", "api.anthropic.com").is_empty());
    assert!(applying("other", "api.openai.com").is_empty());
    assert!(applying("dev", "example.com").is_empty());
}

/// Through ProxyBox's forward proxy, as Codex sends: a body compressed with zstd, judged
/// as it goes, and what passes reaching the origin whole, byte for byte as it was sent; a
/// WebSocket refused with `426`.
#[tokio::test]
async fn through_the_proxy_a_compressed_body_is_judged_and_what_passes_goes_on_whole() {
    use crate::upstream_tests::{Proxy, origin, send, through};
    use http_body_util::{BodyExt, Full};

    let origin_ca = Arc::new(mondenkind_tls::Authority::ephemeral().unwrap());
    // What the origin received of each body, read whole before it answers.
    let received: Arc<std::sync::Mutex<Vec<Bytes>>> = Arc::default();
    let store = received.clone();
    let origin = origin(
        &origin_ca,
        Some(Arc::new(
            move |request: http::Request<hyper::body::Incoming>| {
                let (parts, body) = request.into_parts();
                let coding = parts
                    .headers
                    .get(http::header::CONTENT_ENCODING)
                    .map(|value| value.to_str().unwrap().to_owned())
                    .unwrap_or_default();
                let length = parts
                    .headers
                    .get(http::header::CONTENT_LENGTH)
                    .map(|value| value.to_str().unwrap().to_owned())
                    .unwrap_or_default();
                let path = parts.uri.path().to_owned();
                let store = store.clone();
                let answer = futures_util::stream::once(async move {
                    let bytes = body.collect().await.unwrap().to_bytes();
                    store.lock().unwrap().push(bytes);
                    Ok::<_, std::convert::Infallible>(hyper::body::Frame::data(Bytes::from(
                        format!("origin {path} coding={coding} length={length}"),
                    )))
                });
                http::Response::new(http_body_util::StreamBody::new(answer).boxed())
            },
        )),
    )
    .await;
    let definitions = DefinitionsFile::parse(
        r#"
[permission_sets.ai]
domains = ["api.openai.com"]
[users.alice]
permission_sets = ["ai"]
[environments.dev]
owner = "user:alice"
addresses = ["127.0.0.1/32"]
[[request_rules]]
name = "openai"
hosts = ["api.openai.com"]
inspect = "builtin:openai"
mode = "enforce"
"#,
    )
    .unwrap()
    .into_definitions()
    .unwrap();
    let policy = shared_in_memory_with(definitions.policy().unwrap(), definitions);
    let resolver = FakeResolver::new([(
        RecordType::A,
        Ok(answer(vec![a("api.openai.com.", PUBLIC)])),
    )]);
    let authority = Arc::new(mondenkind_tls::Authority::ephemeral().unwrap());
    let log = Arc::new(EnvLog::new());
    let handler = PolicyConnectHandler::with_dial(policy, resolver, ToListener(origin.address))
        .with_env_log(log.clone())
        .with_tls(
            authority.server_config().unwrap(),
            Arc::new(crate::github::tests::test_minter()),
        );
    let upstream_tls =
        mondenkind_http::tls_config_trusting(origin_ca.certificate_pem().as_bytes()).unwrap();
    let http = mondenkind_http::HttpProxy::new(handler, upstream_tls);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { http.serve(listener).await });
    let proxy = Proxy {
        address,
        authority,
        dialed: Default::default(),
        log: log.clone(),
    };
    let compress = |body: &[u8]| {
        Bytes::from(ruzstd::encoding::compress_to_vec(
            body,
            ruzstd::encoding::CompressionLevel::Fastest,
        ))
    };
    let post = |compressed: Bytes| {
        http::Request::post("/v1/responses")
            .header(http::header::HOST, "api.openai.com")
            .header(http::header::CONTENT_TYPE, "application/json")
            .header(http::header::CONTENT_ENCODING, "zstd")
            .body(Full::new(compressed))
            .unwrap()
    };

    // Searching OpenAI's cache alone passes, and reaches the origin as it was sent: the
    // compressed bytes, not what ProxyBox read of them. Long enough to go in many frames.
    let cached = format!(
        r#"{{"model":"m","input":[{{"role":"user","content":"{}"}}],"tools":[{{"type":"web_search","external_web_access":false}}]}}"#,
        (0..60_000).map(|n| format!("{n:x} ")).collect::<String>()
    );
    let sent = compress(cached.as_bytes());
    assert!(sent.len() > 64 << 10, "{}", sent.len());
    let request = post(sent.clone());
    let length = request
        .headers()
        .get(http::header::CONTENT_LENGTH)
        .map(|value| value.to_str().unwrap().to_owned());
    let stream = through(&proxy, "api.openai.com", &[b"http/1.1"])
        .await
        .unwrap();
    let (status, body) = send(stream, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body.starts_with("origin /v1/responses coding=zstd"),
        "{body}"
    );
    if let Some(length) = length {
        assert!(body.ends_with(&format!("length={length}")), "{body}");
    }
    assert_eq!(*received.lock().unwrap(), [sent]);

    // A live search does not.
    let live = br#"{"model":"m","input":"hi","tools":[{"type":"web_search"}]}"#;
    let stream = through(&proxy, "api.openai.com", &[b"http/1.1"])
        .await
        .unwrap();
    let (status, body) = send(stream, post(compress(live))).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("external_web_access"), "{body}");

    // Nor does a WebSocket: 426.
    let stream = through(&proxy, "api.openai.com", &[b"http/1.1"])
        .await
        .unwrap();
    let upgrade = http::Request::get("/v1/responses")
        .header(http::header::HOST, "api.openai.com")
        .header(http::header::CONNECTION, "Upgrade")
        .header(http::header::UPGRADE, "websocket")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .body(Full::default())
        .unwrap();
    let (status, body) = send(stream, upgrade).await;
    assert_eq!(status, StatusCode::UPGRADE_REQUIRED, "{body}");

    let seen = origin.seen.lock().unwrap();
    assert_eq!(seen.len(), 1, "{seen:?}");
}
