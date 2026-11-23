//! Relaying remote MCP servers to environments over Streamable HTTP.
//!
//! An environment talks to `/v1/mcp/{server}` on the environment API as if it were the
//! server. ProxyBox checks each `tools/call` against the policy, trims `tools/list` answers
//! to the tools allowed, adds the credentials the policy injects for the server's host, and
//! passes everything else through, streams included. Tool calls are the access log.

use std::collections::BTreeSet;

use axum::body::Body;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use bytes::{Bytes, BytesMut};
use http_body_util::{BodyExt, Full};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use jiff::Timestamp;
use mondenkind_core::{Decision, DomainName, EnvironmentId, McpServerId, Tools};
use serde_json::{Value, json};
use std::net::SocketAddr;
use tracing::{debug, info, warn};

use crate::api::{ApiError, ApiState, identify};
use crate::env_log::{Event, Subject, What};
use crate::state::read;

/// The JSON-RPC error code a refused tool call gets.
pub const TOOL_NOT_ALLOWED: i64 = -32001;
/// Headers that belong to the MCP exchange and travel both ways.
const MCP_HEADERS: [&str; 2] = ["mcp-session-id", "mcp-protocol-version"];

#[derive(Debug, thiserror::Error)]
pub enum RelayError {
    #[error("system root certificates: {0}")]
    RootCertificates(std::io::Error),
}

/// The HTTP client the relay reaches servers with.
pub struct Relay {
    client: Client<HttpsConnector<HttpConnector>, Full<Bytes>>,
}

impl std::fmt::Debug for Relay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Relay")
    }
}

impl Relay {
    pub fn new() -> Result<Self, RelayError> {
        let https = HttpsConnectorBuilder::new()
            .with_provider_and_native_roots(rustls::crypto::ring::default_provider())
            .map_err(RelayError::RootCertificates)?
            .https_or_http()
            .enable_http1()
            .build();
        Ok(Self {
            client: Client::builder(TokioExecutor::new()).build(https),
        })
    }
}

/// What the policy says about one environment's use of one server.
struct Access {
    environment: EnvironmentId,
    server: McpServerId,
    url: String,
    tools: Tools,
}

fn access(
    state: &ApiState,
    peer: SocketAddr,
    server: &str,
    now: Timestamp,
) -> Result<Access, ApiError> {
    let policy = read(&state.policy);
    let environment = identify(&policy, peer.ip())?;
    let server = McpServerId::new(server)
        .map_err(|e| ApiError::invalid(format!("MCP server {server:?}: {e}")))?;
    let Some(spec) = policy.definitions().mcp_servers.get(&server) else {
        state.env_log.record(
            &environment.id,
            Event::refused(
                What::Mcp,
                Subject::mcp(server.clone(), None),
                "no such MCP server",
            )
            .advice("check the server's name; `mondenkind mcp list` shows the servers"),
        );
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            mondenkind_api::ErrorCode::InvalidRequest,
            format!("no MCP server named {server}"),
        ));
    };
    let Some(tools) = policy.mcp_servers(environment, now).remove(&server) else {
        info!(environment = %environment.id, %peer, %server, "rejected: no access to the MCP server");
        state.env_log.record(
            &environment.id,
            Event::refused(What::Mcp, Subject::mcp(server.clone(), None), "no access"),
        );
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            mondenkind_api::ErrorCode::NotRequestable,
            format!("no access to MCP server {server}"),
        ));
    };
    Ok(Access {
        environment: environment.id.clone(),
        server,
        url: spec.url.clone(),
        tools,
    })
}

/// `POST /v1/mcp/{server}`: one JSON-RPC message in, its answer out.
pub(crate) async fn post(
    State(state): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(server): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match relay_post(&state, peer, &server, &headers, body).await {
        Ok(response) => response,
        Err(error) => error.into_response(),
    }
}

async fn relay_post(
    state: &ApiState,
    peer: SocketAddr,
    server: &str,
    headers: &HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let now = Timestamp::now();
    let access = access(state, peer, server, now)?;
    let message: Value = serde_json::from_slice(&body)
        .map_err(|e| ApiError::invalid(format!("the body is not a JSON-RPC message: {e}")))?;
    if message.is_array() {
        return Err(ApiError::invalid(
            "JSON-RPC batches are not relayed; send one message at a time",
        ));
    }
    let method = message["method"].as_str().map(str::to_owned);
    if method.as_deref() == Some("tools/call") {
        let tool = message["params"]["name"].as_str().unwrap_or("");
        let decision =
            read(&state.policy).check_tool(&access.environment, &access.server, tool, now);
        match decision {
            Decision::Allow(grant) => {
                info!(environment = %access.environment, %peer, server = %access.server, tool, provenance = ?grant.provenance, "mcp tool call allowed");
                state.env_log.record(
                    &access.environment,
                    Event::allowed(What::Mcp, Subject::mcp(access.server.clone(), Some(tool))),
                );
            }
            Decision::Deny(reason) => {
                info!(environment = %access.environment, %peer, server = %access.server, tool, ?reason, "rejected: mcp tool call");
                state.env_log.record(
                    &access.environment,
                    Event::refused(
                        What::Mcp,
                        Subject::mcp(access.server.clone(), Some(tool)),
                        "tool is not allowed",
                    ),
                );
                return Ok(jsonrpc_error(
                    &message["id"],
                    TOOL_NOT_ALLOWED,
                    &format!("tool {tool} of {} is not allowed", access.server),
                ));
            }
        }
    } else {
        debug!(environment = %access.environment, server = %access.server, method = method.as_deref().unwrap_or("(response)"), "mcp message relayed");
    }

    let request =
        upstream_request(state, peer, &access, Method::POST, headers, Full::new(body)).await?;
    let response = state
        .mcp
        .client
        .request(request)
        .await
        .map_err(|e| bad_gateway(state, &access, e))?;
    let (parts, upstream_body) = response.into_parts();
    let filter = match (method.as_deref(), &access.tools) {
        (Some("tools/list"), Tools::Only(names)) => Some(
            names
                .iter()
                .map(|n| n.as_str().to_owned())
                .collect::<BTreeSet<_>>(),
        ),
        _ => None,
    };
    let mut response = Response::builder().status(parts.status);
    for name in MCP_HEADERS.iter().chain([&"content-type"]) {
        if let Some(value) = parts.headers.get(*name) {
            response = response.header(*name, value.clone());
        }
    }
    let content_type = parts.headers.get(header::CONTENT_TYPE).cloned();
    let body = if is_event_stream(content_type.as_ref()) {
        event_stream_body(upstream_body, filter)
    } else if let Some(allowed) = filter {
        let bytes = upstream_body
            .collect()
            .await
            .map_err(|e| bad_gateway(state, &access, e))?
            .to_bytes();
        match serde_json::from_slice::<Value>(&bytes) {
            Ok(mut message) => {
                filter_tools(&mut message, &allowed);
                Body::from(message.to_string())
            }
            Err(_) => Body::from(bytes),
        }
    } else {
        Body::new(upstream_body.map_err(std::io::Error::other))
    };
    Ok(response.body(body).expect("static response parts"))
}

/// `GET /v1/mcp/{server}`: the server's own stream to the client, passed through.
pub(crate) async fn get(
    State(state): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(server): Path<String>,
    headers: HeaderMap,
) -> Response {
    match relay_plain(&state, peer, &server, Method::GET, &headers).await {
        Ok(response) => response,
        Err(error) => error.into_response(),
    }
}

/// `DELETE /v1/mcp/{server}`: ends the session, passed through.
pub(crate) async fn delete(
    State(state): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Path(server): Path<String>,
    headers: HeaderMap,
) -> Response {
    match relay_plain(&state, peer, &server, Method::DELETE, &headers).await {
        Ok(response) => response,
        Err(error) => error.into_response(),
    }
}

async fn relay_plain(
    state: &ApiState,
    peer: SocketAddr,
    server: &str,
    method: Method,
    headers: &HeaderMap,
) -> Result<Response, ApiError> {
    let access = access(state, peer, server, Timestamp::now())?;
    debug!(environment = %access.environment, server = %access.server, %method, "mcp relayed");
    let request = upstream_request(
        state,
        peer,
        &access,
        method,
        headers,
        Full::new(Bytes::new()),
    )
    .await?;
    let response = state
        .mcp
        .client
        .request(request)
        .await
        .map_err(|e| bad_gateway(state, &access, e))?;
    let (parts, body) = response.into_parts();
    let mut response = Response::builder().status(parts.status);
    for name in MCP_HEADERS.iter().chain([&"content-type"]) {
        if let Some(value) = parts.headers.get(*name) {
            response = response.header(*name, value.clone());
        }
    }
    Ok(response
        .body(Body::new(body.map_err(std::io::Error::other)))
        .expect("static response parts"))
}

/// The request to the server: the client's MCP headers, ProxyBox's identity, and the
/// credentials the policy injects for the server's host.
async fn upstream_request(
    state: &ApiState,
    peer: SocketAddr,
    access: &Access,
    method: Method,
    headers: &HeaderMap,
    body: Full<Bytes>,
) -> Result<http::Request<Full<Bytes>>, ApiError> {
    let uri: Uri = access
        .url
        .parse()
        .map_err(|_| ApiError::invalid(format!("MCP server {}: bad url", access.server)))?;
    let host = uri.host().unwrap_or_default().to_owned();
    let accept = headers
        .get(header::ACCEPT)
        .cloned()
        .unwrap_or_else(|| HeaderValue::from_static("application/json, text/event-stream"));
    let mut request = http::Request::builder()
        .method(method)
        .uri(uri)
        .header(header::ACCEPT, accept)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::USER_AGENT, "mondenkind");
    for name in MCP_HEADERS.iter().chain([&"last-event-id"]) {
        if let Some(value) = headers.get(*name) {
            request = request.header(*name, value.clone());
        }
    }
    let request = request.body(body).expect("static request parts");
    let (mut parts, body) = request.into_parts();
    if let Ok(name) = DomainName::parse(&host) {
        state
            .injector
            .inject(peer, &access.environment, &name, &mut parts, true)
            .await
            .map_err(|rejection| {
                ApiError::new(
                    rejection.status,
                    mondenkind_api::ErrorCode::SecretUnavailable,
                    rejection.reason,
                )
            })?;
    }
    Ok(http::Request::from_parts(parts, body))
}

fn bad_gateway(state: &ApiState, access: &Access, error: impl std::fmt::Display) -> ApiError {
    let server = &access.server;
    warn!(%server, %error, "the MCP server did not answer");
    state.env_log.record(
        &access.environment,
        Event::failed(
            What::Mcp,
            Subject::mcp(server.clone(), None),
            "the MCP server did not answer",
        )
        .advice("not a matter of permission: try again later, or tell the user"),
    );
    ApiError::new(
        StatusCode::BAD_GATEWAY,
        mondenkind_api::ErrorCode::Internal,
        format!("MCP server {server} did not answer: {error}"),
    )
}

fn jsonrpc_error(id: &Value, code: i64, message: &str) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
            .to_string(),
    )
        .into_response()
}

fn is_event_stream(content_type: Option<&HeaderValue>) -> bool {
    content_type
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim_start().starts_with("text/event-stream"))
}

/// Keeps only the allowed tools in a `tools/list` result; says whether it changed anything.
fn filter_tools(message: &mut Value, allowed: &BTreeSet<String>) -> bool {
    let Some(tools) = message
        .get_mut("result")
        .and_then(|r| r.get_mut("tools"))
        .and_then(Value::as_array_mut)
    else {
        return false;
    };
    let before = tools.len();
    tools.retain(|tool| {
        tool["name"]
            .as_str()
            .is_some_and(|name| allowed.contains(name))
    });
    tools.len() != before
}

/// The server's event stream, event by event, with `tools/list` answers trimmed when
/// `filter` says so.
fn event_stream_body(upstream: hyper::body::Incoming, filter: Option<BTreeSet<String>>) -> Body {
    let (sender, receiver) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(16);
    tokio::spawn(async move {
        let mut upstream = upstream;
        let mut buffer = BytesMut::new();
        while let Some(frame) = upstream.frame().await {
            let frame = match frame {
                Ok(frame) => frame,
                Err(error) => {
                    let _ = sender.send(Err(std::io::Error::other(error))).await;
                    return;
                }
            };
            let Some(data) = frame.data_ref() else {
                continue;
            };
            buffer.extend_from_slice(data);
            while let Some(end) = event_end(&buffer) {
                let event = buffer.split_to(end);
                let out = match &filter {
                    Some(allowed) => rewrite_event(&event, allowed),
                    None => event.freeze(),
                };
                if sender.send(Ok(out)).await.is_err() {
                    return;
                }
            }
        }
        if !buffer.is_empty() {
            let out = match &filter {
                Some(allowed) => rewrite_event(&buffer, allowed),
                None => buffer.freeze(),
            };
            let _ = sender.send(Ok(out)).await;
        }
    });
    let stream = futures_util::stream::unfold(receiver, |mut receiver| async move {
        receiver.recv().await.map(|item| (item, receiver))
    });
    Body::from_stream(stream)
}

/// Where the first complete event in `buffer` ends (after its blank line), if any.
fn event_end(buffer: &[u8]) -> Option<usize> {
    let lf = buffer.windows(2).position(|w| w == b"\n\n").map(|i| i + 2);
    let crlf = buffer
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4);
    match (lf, crlf) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// One SSE event with its `data` lines, if they carry a `tools/list` result, trimmed to the
/// allowed tools. Anything else comes back as it was.
fn rewrite_event(event: &[u8], allowed: &BTreeSet<String>) -> Bytes {
    let Ok(text) = std::str::from_utf8(event) else {
        return Bytes::copy_from_slice(event);
    };
    let newline = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let mut data = Vec::new();
    let mut others = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("data:") {
            data.push(rest.strip_prefix(' ').unwrap_or(rest));
        } else if !line.is_empty() {
            others.push(line);
        }
    }
    let joined = data.join("\n");
    let Ok(mut message) = serde_json::from_str::<Value>(&joined) else {
        return Bytes::copy_from_slice(event);
    };
    if !filter_tools(&mut message, allowed) {
        return Bytes::copy_from_slice(event);
    }
    let mut out = String::new();
    for line in others {
        out.push_str(line);
        out.push_str(newline);
    }
    out.push_str("data: ");
    out.push_str(&message.to_string());
    out.push_str(newline);
    out.push_str(newline);
    Bytes::from(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeMap;
    use std::net::Ipv4Addr;
    use std::sync::{Arc, Mutex};

    use axum::Router;
    use axum::http::HeaderName;
    use axum::routing::{delete as axum_delete, get as axum_get, post as axum_post};
    use mondenkind_core::{
        Attachment, Injection, IsolatedEnvironment, McpAccess, Permission, PermissionSet,
        PermissionSetId, Principal, SecretName, SecretParameter, UserId,
    };
    use mondenkind_store::{
        Definitions, McpServerSpec, SecretKind, SecretSource, SecretSpec, Secrets,
    };
    use tower::ServiceExt;

    use super::*;
    use crate::api::environment_router;
    use crate::notify::Notifications;
    use crate::state::SharedPolicy;

    const DEV_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 5);
    const OTHER_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 6);

    /// What the fake server saw: (path, api key header, message) per POST.
    #[derive(Default)]
    struct Seen {
        posts: Mutex<Vec<(String, Option<String>, Value)>>,
    }

    fn tools() -> Value {
        json!([
            {"name": "get-library-docs", "description": "docs"},
            {"name": "resolve-library-id", "description": "ids"},
            {"name": "delete-everything", "description": "no"},
        ])
    }

    async fn mcp_post(
        State(seen): State<Arc<Seen>>,
        uri: Uri,
        headers: HeaderMap,
        body: Bytes,
    ) -> Response {
        let message: Value = serde_json::from_slice(&body).unwrap();
        let key = headers
            .get("x-api-key")
            .map(|v| v.to_str().unwrap().to_owned());
        seen.posts
            .lock()
            .unwrap()
            .push((uri.path().to_owned(), key, message.clone()));
        let id = message["id"].clone();
        let result = match message["method"].as_str().unwrap_or("") {
            "initialize" => {
                json!({"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "fake"}})
            }
            "tools/list" => json!({"tools": tools()}),
            "tools/call" => {
                json!({"content": [{"type": "text", "text": format!("called {}", message["params"]["name"].as_str().unwrap())}]})
            }
            _ => json!({}),
        };
        let response = json!({"jsonrpc": "2.0", "id": id, "result": result});
        if uri.path() == "/sse" {
            let notification = json!({"jsonrpc": "2.0", "method": "notifications/message", "params": {"level": "info", "data": "hello"}});
            let body =
                format!("event: message\ndata: {notification}\n\nid: 7\ndata: {response}\n\n");
            return (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "text/event-stream"),
                    (HeaderName::from_static("mcp-session-id"), "sess-1"),
                ],
                body,
            )
                .into_response();
        }
        (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "application/json"),
                (HeaderName::from_static("mcp-session-id"), "sess-1"),
            ],
            response.to_string(),
        )
            .into_response()
    }

    async fn mcp_get(headers: HeaderMap) -> Response {
        let session = headers
            .get("mcp-session-id")
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default();
        (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/event-stream")],
            format!("data: {{\"jsonrpc\":\"2.0\",\"method\":\"notifications/ping\",\"params\":{{\"session\":\"{session}\"}}}}\n\n"),
        )
            .into_response()
    }

    async fn mcp_delete() -> StatusCode {
        StatusCode::NO_CONTENT
    }

    async fn fake_server() -> (Arc<Seen>, u16) {
        let seen = Arc::new(Seen::default());
        let router = Router::new()
            .route(
                "/mcp",
                axum_post(mcp_post)
                    .get(axum_get(mcp_get))
                    .delete(axum_delete(mcp_delete)),
            )
            .route("/sse", axum_post(mcp_post))
            .with_state(seen.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        (seen, port)
    }

    /// alice's `dev` may call two tools of `docs`, with her `key` injected into localhost;
    /// bob's `other` has nothing.
    fn policy(url: &str, key_file: &std::path::Path) -> SharedPolicy {
        let alice = Principal::User(UserId::new("alice").unwrap());
        let bob = Principal::User(UserId::new("bob").unwrap());
        let mut docs = PermissionSet::new(
            PermissionSetId::new("docs").unwrap(),
            vec![Permission::Mcp(
                McpAccess::from_parts(
                    "docs",
                    Some(&[
                        "get-library-docs".to_owned(),
                        "resolve-library-id".to_owned(),
                    ]),
                )
                .unwrap(),
            )],
        );
        docs.secrets.push(SecretParameter {
            name: SecretName::new("key").unwrap(),
            scope: Default::default(),
            inject: vec![Injection::from_parts("localhost", "X-Api-Key", None).unwrap()],
            ssh: Vec::new(),
        });
        let mut dev = IsolatedEnvironment::new(EnvironmentId::new("dev").unwrap(), alice.clone());
        dev.addresses
            .insert(format!("{DEV_IP}/32").parse().unwrap());
        let mut other = IsolatedEnvironment::new(EnvironmentId::new("other").unwrap(), bob.clone());
        other
            .addresses
            .insert(format!("{OTHER_IP}/32").parse().unwrap());
        let definitions = Definitions {
            permission_sets: vec![docs],
            attachments: BTreeMap::from([
                (
                    alice.clone(),
                    Attachment {
                        granted: vec![PermissionSetId::new("docs").unwrap()],
                        requestable: Vec::new(),
                        selectable: Vec::new(),
                    },
                ),
                (bob, Attachment::default()),
            ]),
            environments: vec![dev, other],
            contacts: BTreeMap::new(),
            group_contacts: BTreeMap::new(),
            mcp_servers: BTreeMap::from([(
                McpServerId::new("docs").unwrap(),
                McpServerSpec {
                    url: url.to_owned(),
                    description: "fake".into(),
                },
            )]),
            members: BTreeMap::new(),
            additional_groups: BTreeMap::new(),
            nodes: BTreeMap::new(),
            kubernetes_namespaces: BTreeMap::new(),
            secrets: BTreeMap::from([(
                alice,
                Secrets::from([(
                    SecretName::new("key").unwrap(),
                    SecretSpec {
                        kind: SecretKind::Opaque,
                        source: SecretSource::File(key_file.to_owned()),
                        description: String::new(),
                        readable: false,
                    },
                )]),
            )]),
        };
        let policy = definitions.policy().unwrap();
        crate::state::shared_in_memory_with(policy, definitions)
    }

    fn state(policy: SharedPolicy) -> ApiState {
        let github = Arc::new(crate::github::tests::test_minter());
        ApiState {
            injector: Arc::new(crate::http::PolicyRequestHandler::new(
                policy.clone(),
                github.clone(),
            )),
            policy,
            notifications: Notifications::none(),
            approval_channel: None,
            authority: None,
            github,
            mcp: Arc::new(Relay::new().unwrap()),
            nodes: None,
            dist_dir: std::path::PathBuf::from("/nonexistent"),
            env_log: Arc::new(crate::env_log::EnvLog::new()),
            gcp: None,
            jwt: None,
            listeners: Default::default(),
            environment_names: Default::default(),
            warpgate: None,
        }
    }

    async fn call(
        policy: &SharedPolicy,
        peer: Ipv4Addr,
        method: &str,
        path: &str,
        body: Option<Value>,
        extra: &[(&str, &str)],
    ) -> (StatusCode, HeaderMap, String) {
        let mut request = http::Request::builder().method(method).uri(path);
        for (name, value) in extra {
            request = request.header(*name, *value);
        }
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
        let response = environment_router(state(policy.clone()))
            .oneshot(request)
            .await
            .unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (status, headers, String::from_utf8(bytes.to_vec()).unwrap())
    }

    fn rpc(id: u64, method: &str, params: Value) -> Value {
        json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
    }

    fn key_file(tag: &str) -> std::path::PathBuf {
        let path =
            std::env::temp_dir().join(format!("mondenkind-mcp-{}-{tag}.key", std::process::id()));
        std::fs::write(&path, "s3cret\n").unwrap();
        path
    }

    #[tokio::test]
    async fn tool_calls_are_checked_lists_trimmed_and_credentials_added() {
        let (seen, port) = fake_server().await;
        let key = key_file("json");
        let policy = policy(&format!("http://localhost:{port}/mcp"), &key);

        let (status, headers, body) = call(
            &policy,
            DEV_IP,
            "POST",
            "/v1/mcp/docs",
            Some(rpc(1, "initialize", json!({}))),
            &[],
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(headers["mcp-session-id"], "sess-1");
        assert_eq!(headers[header::CONTENT_TYPE], "application/json");
        let answer: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(answer["result"]["serverInfo"]["name"], "fake");

        let (status, _, body) = call(
            &policy,
            DEV_IP,
            "POST",
            "/v1/mcp/docs",
            Some(rpc(2, "tools/list", json!({}))),
            &[("mcp-session-id", "sess-1")],
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let answer: Value = serde_json::from_str(&body).unwrap();
        let names: Vec<&str> = answer["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["get-library-docs", "resolve-library-id"]);

        let (status, _, body) = call(
            &policy,
            DEV_IP,
            "POST",
            "/v1/mcp/docs",
            Some(rpc(
                3,
                "tools/call",
                json!({"name": "get-library-docs", "arguments": {}}),
            )),
            &[],
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let answer: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            answer["result"]["content"][0]["text"],
            "called get-library-docs"
        );

        let (status, _, body) = call(
            &policy,
            DEV_IP,
            "POST",
            "/v1/mcp/docs",
            Some(rpc(
                4,
                "tools/call",
                json!({"name": "delete-everything", "arguments": {}}),
            )),
            &[],
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let answer: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(answer["error"]["code"], TOOL_NOT_ALLOWED);
        assert_eq!(answer["id"], 4);

        // Every message that reached the server carried the injected key; the refused call
        // never got there.
        {
            let posts = seen.posts.lock().unwrap();
            let methods: Vec<&str> = posts
                .iter()
                .map(|(_, _, m)| m["method"].as_str().unwrap())
                .collect();
            assert_eq!(methods, ["initialize", "tools/list", "tools/call"]);
            assert!(
                posts
                    .iter()
                    .all(|(_, key, _)| key.as_deref() == Some("s3cret"))
            );
        }

        // No grant, unknown server, and batches.
        let (status, _, body) = call(
            &policy,
            OTHER_IP,
            "POST",
            "/v1/mcp/docs",
            Some(rpc(5, "initialize", json!({}))),
            &[],
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        let (status, _, _) = call(
            &policy,
            DEV_IP,
            "POST",
            "/v1/mcp/nope",
            Some(rpc(5, "initialize", json!({}))),
            &[],
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _, body) = call(
            &policy,
            DEV_IP,
            "POST",
            "/v1/mcp/docs",
            Some(json!([rpc(6, "ping", json!({}))])),
            &[],
        )
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        std::fs::remove_file(key).unwrap();
    }

    #[tokio::test]
    async fn a_server_that_checks_tokens_is_told_who_calls() {
        let (seen, port) = fake_server().await;
        let text = format!(
            r#"
[mcp_servers.notes]
url = "http://localhost:{port}/mcp"

[permission_sets.notes]
mcp = [{{ server = "notes" }}]
jwt = [{{ audience = "notes-mcp", claims = {{ roles = ["reader"] }}, inject = {{ domain = "localhost", header = "X-Api-Key", format = "Bearer {{value}}" }} }}]

[users.alice]
permission_sets = ["notes"]

[environments.dev]
owner = "user:alice"
addresses = ["{DEV_IP}/32"]
"#
        );
        let definitions = crate::definitions::DefinitionsFile::parse(&text)
            .unwrap()
            .into_definitions()
            .unwrap();
        let policy = definitions.policy().unwrap();
        let policy = crate::state::shared_in_memory_with(policy, definitions);
        let key = std::env::temp_dir()
            .join(format!("mondenkind-mcp-jwt-{}", uuid::Uuid::new_v4()))
            .join("issuer.p8");
        let jwt = Arc::new(crate::jwt::Jwt::new(
            Arc::new(crate::oidc::Issuer::open(&key, "https://proxybox.example").unwrap()),
            jiff::SignedDuration::from_mins(10),
            None,
        ));
        let github = Arc::new(crate::github::tests::test_minter());
        let state = ApiState {
            injector: Arc::new(
                crate::http::PolicyRequestHandler::new(policy.clone(), github)
                    .with_jwt(jwt.clone()),
            ),
            jwt: Some(jwt.clone()),
            ..state(policy)
        };

        // The relay speaks for the environment: no placeholder is asked of it.
        let mut request = http::Request::builder()
            .method("POST")
            .uri("/v1/mcp/notes")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                rpc(1, "tools/call", json!({"name": "search", "arguments": {}})).to_string(),
            ))
            .unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from((DEV_IP, 40000))));
        let response = environment_router(state).oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let posts = seen.posts.lock().unwrap();
        let sent = posts[0].1.as_deref().unwrap();
        let claims = jwt
            .issuer()
            .verify(
                sent.strip_prefix("Bearer ").unwrap(),
                jiff::Timestamp::now(),
            )
            .unwrap();
        assert_eq!(claims["aud"], "notes-mcp");
        assert_eq!(claims["sub"], "dev");
        assert_eq!(claims["owner"], "user:alice");
        assert_eq!(claims["roles"], json!(["reader"]));
    }

    #[tokio::test]
    async fn event_streams_pass_through_with_lists_trimmed_per_event() {
        let (_seen, port) = fake_server().await;
        let key = key_file("sse");
        let policy = policy(&format!("http://localhost:{port}/sse"), &key);
        let (status, headers, body) = call(
            &policy,
            DEV_IP,
            "POST",
            "/v1/mcp/docs",
            Some(rpc(2, "tools/list", json!({}))),
            &[],
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(headers[header::CONTENT_TYPE], "text/event-stream");
        let events: Vec<&str> = body.split("\n\n").filter(|e| !e.is_empty()).collect();
        assert_eq!(events.len(), 2, "{body}");
        assert!(
            events[0].starts_with("event: message\ndata: "),
            "{}",
            events[0]
        );
        assert!(events[0].contains("notifications/message"));
        assert!(events[1].starts_with("id: 7\ndata: "), "{}", events[1]);
        let answer: Value =
            serde_json::from_str(events[1].trim_start_matches("id: 7\ndata: ")).unwrap();
        let names: Vec<&str> = answer["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["get-library-docs", "resolve-library-id"]);
        std::fs::remove_file(key).unwrap();
    }

    #[tokio::test]
    async fn get_and_delete_are_passed_through_with_the_session() {
        let (_seen, port) = fake_server().await;
        let key = key_file("get");
        let policy = policy(&format!("http://localhost:{port}/mcp"), &key);
        let (status, headers, body) = call(
            &policy,
            DEV_IP,
            "GET",
            "/v1/mcp/docs",
            None,
            &[
                ("mcp-session-id", "sess-9"),
                ("accept", "text/event-stream"),
            ],
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(headers[header::CONTENT_TYPE], "text/event-stream");
        assert!(body.contains("\"session\":\"sess-9\""), "{body}");
        let (status, _, _) = call(
            &policy,
            DEV_IP,
            "DELETE",
            "/v1/mcp/docs",
            None,
            &[("mcp-session-id", "sess-9")],
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let (status, _, _) = call(&policy, OTHER_IP, "GET", "/v1/mcp/docs", None, &[]).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        std::fs::remove_file(key).unwrap();
    }

    #[tokio::test]
    async fn the_servers_an_environment_may_use_are_listed_with_their_tools() {
        let key = key_file("list");
        let policy = policy("http://localhost:1/mcp", &key);
        let (status, _, body) = call(&policy, DEV_IP, "GET", "/v1/mcp", None, &[]).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let servers: Vec<mondenkind_api::McpServer> = serde_json::from_str(&body).unwrap();
        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0].name, "docs");
        assert_eq!(servers[0].path, "/v1/mcp/docs");
        assert_eq!(servers[0].description, "fake");
        assert_eq!(
            servers[0].tools.as_deref(),
            Some(
                &[
                    "get-library-docs".to_owned(),
                    "resolve-library-id".to_owned()
                ][..]
            )
        );
        let (status, _, body) = call(&policy, OTHER_IP, "GET", "/v1/mcp", None, &[]).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body, "[]");
        std::fs::remove_file(key).unwrap();
    }

    #[test]
    fn events_are_split_and_rewritten() {
        assert_eq!(event_end(b"data: x\n\nrest"), Some(9));
        assert_eq!(event_end(b"data: x\r\n\r\nrest"), Some(11));
        assert_eq!(event_end(b"data: x\n"), None);
        let allowed: BTreeSet<String> = ["a".to_owned()].into_iter().collect();
        let event = b"id: 1\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[{\"name\":\"a\"},{\"name\":\"b\"}]}}\n\n";
        let out = rewrite_event(event, &allowed);
        assert_eq!(
            std::str::from_utf8(&out).unwrap(),
            "id: 1\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[{\"name\":\"a\"}]}}\n\n"
        );
        let untouched = b": keep-alive\n\n";
        assert_eq!(rewrite_event(untouched, &allowed).as_ref(), untouched);
        let other = b"data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\"}\n\n";
        assert_eq!(rewrite_event(other, &allowed).as_ref(), other);
    }
}
