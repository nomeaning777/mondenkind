//! Relaying remote MCP servers to environments over Streamable HTTP.
//!
//! An environment talks to `/v1/mcp/{server}` on the environment API as if it were the
//! server. ProxyBox checks each `tools/call` against the policy, trims `tools/list` answers
//! to the tools allowed, adds the credentials the policy injects for the server's host, and
//! passes everything else through, streams included. Tool calls are the access log.
//!
//! The headers 2026-07-28 has a request carry beside its body, `Mcp-Method` and `Mcp-Name`,
//! are made from the body ProxyBox read, so that the server is told what ProxyBox checked.

use std::collections::BTreeSet;

use axum::body::Body;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use bytes::{Bytes, BytesMut};
use http_body_util::{BodyExt, Full};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use jiff::Timestamp;
use mondenkind_core::{Decision, DomainName, EnvironmentId, McpServerId, Tools};
use mondenkind_http::RequestHandler;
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
/// The headers of a server's answer that reach the client: the MCP exchange's, the type of
/// the body, and the methods a `405` says the endpoint takes.
const ANSWER_HEADERS: [&str; 4] = [
    "mcp-session-id",
    "mcp-protocol-version",
    "content-type",
    "allow",
];
/// The start of the headers that mirror the arguments a tool marks with `x-mcp-header`
/// (2026-07-28). The server checks them against the arguments; ProxyBox passes them on,
/// but for those named like a header it puts credentials into.
const MCP_PARAM_PREFIX: &str = "mcp-param-";
/// What a header value Base64-encoded by 2026-07-28's rule starts and ends with.
const BASE64_START: &str = "=?base64?";
const BASE64_END: &str = "?=";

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

    let mirrored = mirrored_headers(&message);
    let request = upstream_request(
        state,
        peer,
        &access,
        Method::POST,
        headers,
        &mirrored,
        Full::new(body),
    )
    .await?;
    let response = exchange(state, peer, &access, request).await?;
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
    let response = answer(&parts);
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
        &[],
        Full::new(Bytes::new()),
    )
    .await?;
    let response = exchange(state, peer, &access, request).await?;
    let (parts, body) = response.into_parts();
    Ok(answer(&parts)
        .body(Body::new(body.map_err(std::io::Error::other)))
        .expect("static response parts"))
}

/// Sends `request` to the server, and tells the injector the status of its answer, as the
/// proxies tell it of every answer: a token the server refuses (`401`) is dropped, and the
/// next request gets a new one.
async fn exchange(
    state: &ApiState,
    peer: SocketAddr,
    access: &Access,
    request: http::Request<Full<Bytes>>,
) -> Result<http::Response<hyper::body::Incoming>, ApiError> {
    let (parts, body) = request.into_parts();
    let sent = parts.clone();
    let response = state
        .mcp
        .client
        .request(http::Request::from_parts(parts, body))
        .await
        .map_err(|e| bad_gateway(state, access, e))?;
    let host = sent.uri.host().unwrap_or_default().to_owned();
    state
        .injector
        .answered(peer, &host, &sent, response.status())
        .await;
    Ok(response)
}

/// The answer to the client: the server's status, and those of its headers it should see.
fn answer(parts: &http::response::Parts) -> http::response::Builder {
    let mut response = Response::builder().status(parts.status);
    for name in ANSWER_HEADERS {
        for value in parts.headers.get_all(name) {
            response = response.header(name, value.clone());
        }
    }
    response
}

/// The request to the server: the client's MCP headers, the headers `mirrored` from the
/// body, ProxyBox's identity, and the credentials the policy injects for the server's host.
async fn upstream_request(
    state: &ApiState,
    peer: SocketAddr,
    access: &Access,
    method: Method,
    headers: &HeaderMap,
    mirrored: &[(&'static str, HeaderValue)],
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
    let domain = DomainName::parse(&host).ok();
    // The relay's requests are let off the check of credentials an environment brings of
    // its own because they carry none of the client's headers but these. A header the
    // policy puts credentials into is not taken from the client, then, even where the
    // injection is not for this request and leaves it as it came.
    let credentials = match &domain {
        Some(domain) => injected_headers(state, &access.environment, domain),
        None => BTreeSet::new(),
    };
    for (name, value) in headers {
        if name.as_str().starts_with(MCP_PARAM_PREFIX) && !credentials.contains(name.as_str()) {
            request = request.header(name, value.clone());
        }
    }
    for (name, value) in mirrored {
        request = request.header(*name, value.clone());
    }
    let request = request.body(body).expect("static request parts");
    let (mut parts, body) = request.into_parts();
    if let Some(name) = domain {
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

/// `Mcp-Method` and `Mcp-Name` for a message, made from its body. A server of 2026-07-28
/// refuses a request that lacks them or whose headers say something else than its body
/// (`-32020`); made from what ProxyBox read, whatever the client sent, they name what
/// ProxyBox checked. A response has neither; `Mcp-Name` is for the methods that act on
/// something named: a tool, a resource or a prompt, and a task of the Tasks extension.
/// Servers of earlier versions ignore both, as they do any header they do not know.
fn mirrored_headers(message: &Value) -> Vec<(&'static str, HeaderValue)> {
    let Some(method) = message["method"].as_str() else {
        return Vec::new();
    };
    let mut headers = Vec::new();
    // A method that cannot be put into a header as it is goes without one: the server says
    // what it makes of that. 2026-07-28 encodes names, not methods.
    if let Some(value) = plain_header_value(method) {
        headers.push(("mcp-method", value));
    }
    let name = match method {
        "tools/call" | "prompts/get" => message["params"]["name"].as_str(),
        "resources/read" => message["params"]["uri"].as_str(),
        "tasks/get" | "tasks/update" | "tasks/cancel" => message["params"]["taskId"].as_str(),
        _ => None,
    };
    if let Some(name) = name {
        headers.push(("mcp-name", encoded_header_value(name)));
    }
    headers
}

/// `value` as a header value by 2026-07-28's rule: as it is when it is plain ASCII, else
/// its UTF-8 Base64-encoded between `=?base64?` and `?=`.
fn encoded_header_value(value: &str) -> HeaderValue {
    plain_header_value(value).unwrap_or_else(|| {
        let encoded = base64::engine::general_purpose::STANDARD.encode(value);
        HeaderValue::try_from(format!("{BASE64_START}{encoded}{BASE64_END}"))
            .expect("Base64 is a header value")
    })
}

/// `value` as a header value, if it can be one as it is: printable ASCII and spaces, no
/// space at either end, and nothing that would be taken for an encoded value. A tab, which
/// HTTP allows, is a control character to 2026-07-28 and is encoded.
fn plain_header_value(value: &str) -> Option<HeaderValue> {
    let printable = value.bytes().all(|b| (b' '..=b'~').contains(&b));
    let padded = value.starts_with(' ') || value.ends_with(' ');
    let looks_encoded = value.starts_with(BASE64_START) && value.ends_with(BASE64_END);
    if !printable || padded || looks_encoded {
        return None;
    }
    HeaderValue::from_str(value).ok()
}

/// The headers, in lower case, the policy puts a secret or a token into on requests from
/// `environment` to `name`, whatever the request's method and path.
fn injected_headers(
    state: &ApiState,
    environment: &EnvironmentId,
    name: &DomainName,
) -> BTreeSet<String> {
    let policy = read(&state.policy);
    let now = Timestamp::now();
    let secrets = policy.injections(environment, name, now);
    let tokens = policy.jwt_injections(environment, name, now);
    secrets
        .iter()
        .map(|i| &i.injection)
        .chain(tokens.iter().map(|t| &t.injection))
        .map(|injection| injection.header().to_ascii_lowercase())
        .collect()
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

    /// What the fake server saw, POST by POST.
    #[derive(Default)]
    struct Seen {
        posts: Mutex<Vec<Post>>,
    }

    struct Post {
        path: String,
        /// The `X-Api-Key` header, where credentials are injected.
        key: Option<String>,
        headers: HeaderMap,
        message: Value,
    }

    impl Seen {
        fn record(&self, uri: &Uri, headers: &HeaderMap, message: &Value) {
            self.posts.lock().unwrap().push(Post {
                path: uri.path().to_owned(),
                key: headers
                    .get("x-api-key")
                    .map(|v| v.to_str().unwrap().to_owned()),
                headers: headers.clone(),
                message: message.clone(),
            });
        }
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
        seen.record(&uri, &headers, &message);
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

    /// A server of 2026-07-28, as Google's Workspace servers are: stateless, `POST` alone,
    /// the headers checked against the body, and `resolve-library-id` asking the user first
    /// (`input_required`, then the same call again with the answer).
    async fn stateless_post(
        State(seen): State<Arc<Seen>>,
        uri: Uri,
        headers: HeaderMap,
        body: Bytes,
    ) -> Response {
        let message: Value = serde_json::from_slice(&body).unwrap();
        seen.record(&uri, &headers, &message);
        let id = message["id"].clone();
        if let Err(mismatch) = check_headers(&headers, &message) {
            return (
                StatusCode::BAD_REQUEST,
                [(header::CONTENT_TYPE, "application/json")],
                json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32020, "message": mismatch}})
                    .to_string(),
            )
                .into_response();
        }
        if id.is_null() {
            return StatusCode::ACCEPTED.into_response();
        }
        let params = &message["params"];
        let result = match message["method"].as_str().unwrap() {
            "tools/list" => json!({"tools": tools()}),
            "tools/call" if params["name"] == "resolve-library-id" => {
                if params["requestState"].is_null() {
                    json!({
                        "resultType": "input_required",
                        "inputRequests": {"approval_choice": {
                            "method": "elicitation/create",
                            "params": {"mode": "form", "message": "Allow?", "requestedSchema": {
                                "type": "object",
                                "properties": {"approval_choice": {"type": "string", "enum": ["ALLOW_ONCE", "DENY_ONCE"]}},
                            }},
                        }},
                        "requestState": "opaque-1",
                    })
                } else if params["requestState"] == "opaque-1"
                    && params["inputResponses"]["approval_choice"]["content"]["approval_choice"]
                        == "ALLOW_ONCE"
                {
                    json!({"resultType": "complete", "content": [{"type": "text", "text": "resolved after approval"}]})
                } else {
                    json!({"resultType": "complete", "isError": true, "content": [{"type": "text", "text": "denied"}]})
                }
            }
            "tools/call" => {
                json!({"resultType": "complete", "content": [{"type": "text", "text": format!("called {}", params["name"].as_str().unwrap())}]})
            }
            "resources/read" => json!({"contents": [{"uri": params["uri"], "text": "read"}]}),
            "prompts/get" => json!({"messages": []}),
            _ => json!({}),
        };
        (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string(),
        )
            .into_response()
    }

    /// The checks 2026-07-28 has a server make of a request's headers.
    fn check_headers(headers: &HeaderMap, message: &Value) -> Result<(), String> {
        if !headers.contains_key("mcp-protocol-version") {
            return Err("Header mismatch: MCP-Protocol-Version is missing".to_owned());
        }
        let one = |name: &str| -> Result<String, String> {
            let values: Vec<_> = headers.get_all(name).iter().collect();
            match values[..] {
                [value] => Ok(value.to_str().unwrap().to_owned()),
                [] => Err(format!("Header mismatch: {name} is missing")),
                _ => Err(format!("Header mismatch: {name} is given twice")),
            }
        };
        let method = message["method"].as_str().unwrap();
        if one("mcp-method")? != method {
            return Err(format!("Header mismatch: Mcp-Method is not {method}"));
        }
        let name = match method {
            "tools/call" | "prompts/get" => &message["params"]["name"],
            "resources/read" => &message["params"]["uri"],
            "tasks/get" | "tasks/update" | "tasks/cancel" => &message["params"]["taskId"],
            _ => return Ok(()),
        };
        if decode_header_value(&one("mcp-name")?) != name.as_str().unwrap() {
            return Err(format!("Header mismatch: Mcp-Name is not {name}"));
        }
        Ok(())
    }

    fn decode_header_value(value: &str) -> String {
        match value
            .strip_prefix("=?base64?")
            .and_then(|v| v.strip_suffix("?="))
        {
            Some(encoded) => String::from_utf8(
                base64::engine::general_purpose::STANDARD
                    .decode(encoded)
                    .unwrap(),
            )
            .unwrap(),
            None => value.to_owned(),
        }
    }

    async fn post_alone() -> Response {
        (
            StatusCode::METHOD_NOT_ALLOWED,
            [(header::ALLOW, "POST")],
            "POST only",
        )
            .into_response()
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
            .route(
                "/stateless",
                axum_post(stateless_post)
                    .get(axum_get(post_alone))
                    .delete(axum_delete(post_alone)),
            )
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
            egress: BTreeMap::new(),
            request_rules: Vec::new(),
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
            egresses: None,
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
        // never got there. A server of an earlier version is given Mcp-Method too.
        {
            let posts = seen.posts.lock().unwrap();
            let methods: Vec<&str> = posts
                .iter()
                .map(|p| p.message["method"].as_str().unwrap())
                .collect();
            assert_eq!(methods, ["initialize", "tools/list", "tools/call"]);
            assert!(posts.iter().all(|p| p.key.as_deref() == Some("s3cret")));
            assert!(posts.iter().all(|p| p.path == "/mcp"));
            assert!(
                posts
                    .iter()
                    .all(|p| p.headers["mcp-method"] == p.message["method"].as_str().unwrap())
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
        let sent = posts[0].key.as_deref().unwrap();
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

    /// The `Authorization` of every request a server that refuses PagerDuty's first token saw.
    #[derive(Default)]
    struct Refusing {
        seen: Mutex<Vec<String>>,
    }

    /// Answers `401` to `Bearer pd-app-1`, as PagerDuty's MCP server would a revoked token,
    /// and anything else as the fake server does.
    async fn refuse_first_token(
        State(refusing): State<Arc<Refusing>>,
        method: Method,
        headers: HeaderMap,
    ) -> Response {
        let authorization = headers
            .get(header::AUTHORIZATION)
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default();
        refusing.seen.lock().unwrap().push(authorization.clone());
        if authorization == "Bearer pd-app-1" {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        match method {
            Method::POST => (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/json")],
                json!({"jsonrpc": "2.0", "id": 1, "result": {"tools": []}}).to_string(),
            )
                .into_response(),
            Method::GET => (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "text/event-stream")],
                "data: {}\n\n",
            )
                .into_response(),
            _ => StatusCode::NO_CONTENT.into_response(),
        }
    }

    #[tokio::test]
    async fn a_pagerduty_token_the_server_refuses_is_made_again_for_the_next_relayed_request() {
        use crate::pagerduty::tests::{CLIENT_SECRET, app, fake_pagerduty, test_pagerduty};
        for method in ["POST", "GET", "DELETE"] {
            let refusing = Arc::new(Refusing::default());
            let router = Router::new()
                .route(
                    "/mcp",
                    axum_post(refuse_first_token)
                        .get(refuse_first_token)
                        .delete(refuse_first_token),
                )
                .with_state(refusing.clone());
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
            let (fake, base) = fake_pagerduty().await;
            let secret_file = key_file(&format!("pagerduty-{method}"));
            std::fs::write(&secret_file, CLIENT_SECRET).unwrap();

            // alice's `dev` may use the server `pd`, with her PagerDuty App's token.
            let alice = Principal::User(UserId::new("alice").unwrap());
            let mut set = PermissionSet::new(
                PermissionSetId::new("pd").unwrap(),
                vec![Permission::Mcp(McpAccess::from_parts("pd", None).unwrap())],
            );
            set.secrets.push(SecretParameter {
                name: SecretName::new("pagerduty").unwrap(),
                scope: Default::default(),
                inject: vec![
                    Injection::from_parts("localhost", "Authorization", Some("Bearer {value}"))
                        .unwrap(),
                ],
                ssh: Vec::new(),
            });
            let mut dev =
                IsolatedEnvironment::new(EnvironmentId::new("dev").unwrap(), alice.clone());
            dev.addresses
                .insert(format!("{DEV_IP}/32").parse().unwrap());
            let definitions = Definitions {
                permission_sets: vec![set],
                attachments: BTreeMap::from([(
                    alice.clone(),
                    Attachment {
                        granted: vec![PermissionSetId::new("pd").unwrap()],
                        requestable: Vec::new(),
                        selectable: Vec::new(),
                    },
                )]),
                environments: vec![dev],
                mcp_servers: BTreeMap::from([(
                    McpServerId::new("pd").unwrap(),
                    McpServerSpec {
                        url: format!("http://localhost:{port}/mcp"),
                        description: "fake".into(),
                    },
                )]),
                secrets: BTreeMap::from([(
                    alice,
                    Secrets::from([(
                        SecretName::new("pagerduty").unwrap(),
                        SecretSpec {
                            kind: SecretKind::PagerdutyApp(app()),
                            source: SecretSource::File(secret_file.clone()),
                            description: String::new(),
                            readable: false,
                        },
                    )]),
                )]),
                ..Definitions::default()
            };
            let policy =
                crate::state::shared_in_memory_with(definitions.policy().unwrap(), definitions);
            // One injector for every request, as ProxyBox has, which keeps the tokens.
            let mut state = state(policy.clone());
            state.injector = Arc::new(
                crate::http::PolicyRequestHandler::new(policy, state.github.clone())
                    .with_pagerduty(Arc::new(test_pagerduty(base))),
            );
            let send = || {
                let mut request = http::Request::builder()
                    .method(method)
                    .uri("/v1/mcp/pd")
                    .header(header::ACCEPT, "application/json, text/event-stream");
                let body = if method == "POST" {
                    request = request.header(header::CONTENT_TYPE, "application/json");
                    Body::from(rpc(1, "tools/list", json!({})).to_string())
                } else {
                    Body::empty()
                };
                let mut request = request.body(body).unwrap();
                request
                    .extensions_mut()
                    .insert(ConnectInfo(SocketAddr::from((DEV_IP, 40000))));
                environment_router(state.clone()).oneshot(request)
            };
            // The server refuses the first token: passed on as it came, and dropped.
            let refused = send().await.unwrap();
            assert_eq!(refused.status(), StatusCode::UNAUTHORIZED, "{method}");
            // The next request gets a new one.
            let next = send().await.unwrap();
            assert!(next.status().is_success(), "{method}: {}", next.status());
            assert_eq!(
                *refusing.seen.lock().unwrap(),
                ["Bearer pd-app-1", "Bearer pd-app-2"],
                "{method}"
            );
            assert_eq!(fake.calls_of("client_credentials").len(), 2, "{method}");
            std::fs::remove_file(secret_file).unwrap();
        }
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

    /// What 2026-07-28 has every request carry.
    const PROTOCOL_VERSION: (&str, &str) = ("mcp-protocol-version", "2026-07-28");

    #[tokio::test]
    async fn a_stateless_server_is_told_the_method_and_name_the_relay_checked() {
        let (seen, port) = fake_server().await;
        let key = key_file("stateless");
        let policy = policy(&format!("http://localhost:{port}/stateless"), &key);

        // `_meta` reaches the server as it was, and the answer is trimmed.
        let meta = json!({
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientInfo": {"name": "agent", "version": "1"},
            "io.modelcontextprotocol/clientCapabilities": {"elicitation": {"form": {}}},
        });
        let (status, _, body) = call(
            &policy,
            DEV_IP,
            "POST",
            "/v1/mcp/docs",
            Some(rpc(1, "tools/list", json!({"_meta": meta}))),
            &[PROTOCOL_VERSION],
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

        // What the client says in the headers counts for nothing: the server hears of the
        // tool the relay allowed.
        let (status, _, body) = call(
            &policy,
            DEV_IP,
            "POST",
            "/v1/mcp/docs",
            Some(rpc(
                2,
                "tools/call",
                json!({"name": "get-library-docs", "arguments": {}, "_meta": meta}),
            )),
            &[
                PROTOCOL_VERSION,
                ("mcp-method", "tools/list"),
                ("mcp-name", "delete-everything"),
                ("mcp-param-library", "tokio"),
            ],
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let answer: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            answer["result"]["content"][0]["text"],
            "called get-library-docs"
        );

        // A resource is named by its URI; a name that is not plain ASCII goes Base64-encoded.
        let (status, _, body) = call(
            &policy,
            DEV_IP,
            "POST",
            "/v1/mcp/docs",
            Some(rpc(
                3,
                "resources/read",
                json!({"uri": "file:///projects/myapp/config.json"}),
            )),
            &[PROTOCOL_VERSION],
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, _, body) = call(
            &policy,
            DEV_IP,
            "POST",
            "/v1/mcp/docs",
            Some(rpc(4, "prompts/get", json!({"name": "要約"}))),
            &[PROTOCOL_VERSION],
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");

        // A task of the Tasks extension is named by its id.
        let (status, _, body) = call(
            &policy,
            DEV_IP,
            "POST",
            "/v1/mcp/docs",
            Some(rpc(6, "tasks/get", json!({"taskId": "task-7"}))),
            &[PROTOCOL_VERSION],
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");

        // A notification has its method said too.
        let (status, _, body) = call(
            &policy,
            DEV_IP,
            "POST",
            "/v1/mcp/docs",
            Some(json!({"jsonrpc": "2.0", "method": "notifications/initialized"})),
            &[PROTOCOL_VERSION],
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");

        // A refused call is refused by the relay, as before.
        let (status, _, body) = call(
            &policy,
            DEV_IP,
            "POST",
            "/v1/mcp/docs",
            Some(rpc(
                5,
                "tools/call",
                json!({"name": "delete-everything", "arguments": {}}),
            )),
            &[PROTOCOL_VERSION],
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let answer: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(answer["error"]["code"], TOOL_NOT_ALLOWED);

        let posts = seen.posts.lock().unwrap();
        let sent: Vec<(&str, Option<&str>)> = posts
            .iter()
            .map(|p| {
                (
                    p.headers["mcp-method"].to_str().unwrap(),
                    p.headers.get("mcp-name").map(|v| v.to_str().unwrap()),
                )
            })
            .collect();
        assert_eq!(
            sent,
            [
                ("tools/list", None),
                ("tools/call", Some("get-library-docs")),
                ("resources/read", Some("file:///projects/myapp/config.json")),
                ("prompts/get", Some("=?base64?6KaB57SE?=")),
                ("tasks/get", Some("task-7")),
                ("notifications/initialized", None),
            ]
        );
        assert_eq!(posts[0].message["params"]["_meta"], meta);
        assert_eq!(posts[1].message["params"]["_meta"], meta);
        // An argument's header is the server's to check; it goes as the client sent it.
        assert_eq!(posts[1].headers["mcp-param-library"], "tokio");
        assert!(posts.iter().all(|p| p.key.as_deref() == Some("s3cret")));
        std::fs::remove_file(key).unwrap();
    }

    /// alice's `dev` may use `docs`, whose host her `account` goes into as
    /// `Mcp-Param-Account`, on `paths` when given.
    fn account_policy(port: u16, dir: &std::path::Path, paths: Option<&str>) -> SharedPolicy {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("account"), "s3cret\n").unwrap();
        let paths = paths
            .map(|p| format!(", paths = [\"{p}\"]"))
            .unwrap_or_default();
        let text = format!(
            r#"
[mcp_servers.docs]
url = "http://localhost:{port}/stateless"

[permission_sets.docs]
mcp = [{{ server = "docs" }}]
secrets = ["account"]
inject = [
  {{ secret = "account", domain = "localhost", header = "Mcp-Param-Account"{paths} }},
]

[users.alice]
permission_sets = ["docs"]

[users.alice.secrets.account]
file = "{dir}/account"

[environments.dev]
owner = "user:alice"
addresses = ["{DEV_IP}/32"]
"#,
            dir = dir.display(),
        );
        let definitions = crate::definitions::DefinitionsFile::parse(&text)
            .unwrap()
            .into_definitions()
            .unwrap();
        let policy = definitions.policy().unwrap();
        crate::state::shared_in_memory_with(policy, definitions)
    }

    /// A call to `get-library-docs` with an argument's header and a value of the client's
    /// own in `Mcp-Param-Account`.
    async fn call_with_an_account_of_the_clients(policy: &SharedPolicy) {
        let (status, _, body) = call(
            policy,
            DEV_IP,
            "POST",
            "/v1/mcp/docs",
            Some(rpc(
                1,
                "tools/call",
                json!({"name": "get-library-docs", "arguments": {}}),
            )),
            &[
                PROTOCOL_VERSION,
                ("mcp-param-library", "tokio"),
                ("mcp-param-account", "someone-elses"),
            ],
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    #[tokio::test]
    async fn argument_headers_pass_on_beside_an_injected_one() {
        let (seen, port) = fake_server().await;
        let dir = std::env::temp_dir().join(format!("mondenkind-mcp-{}", uuid::Uuid::new_v4()));
        let policy = account_policy(port, &dir, None);
        call_with_an_account_of_the_clients(&policy).await;
        let posts = seen.posts.lock().unwrap();
        assert_eq!(posts[0].headers["mcp-param-library"], "tokio");
        let accounts: Vec<_> = posts[0]
            .headers
            .get_all("mcp-param-account")
            .iter()
            .collect();
        assert_eq!(accounts, ["s3cret"]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn a_header_credentials_go_into_does_not_carry_the_clients_value_where_none_is_injected()
    {
        let (seen, port) = fake_server().await;
        let dir = std::env::temp_dir().join(format!("mondenkind-mcp-{}", uuid::Uuid::new_v4()));
        // The injection is for other paths: nothing replaces what the client sent.
        let policy = account_policy(port, &dir, Some("/elsewhere"));
        call_with_an_account_of_the_clients(&policy).await;
        let posts = seen.posts.lock().unwrap();
        assert_eq!(posts[0].headers["mcp-param-library"], "tokio");
        assert!(!posts[0].headers.contains_key("mcp-param-account"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn input_required_round_trips_pass_through() {
        let (seen, port) = fake_server().await;
        let key = key_file("input-required");
        let policy = policy(&format!("http://localhost:{port}/stateless"), &key);
        let meta = json!({
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {"elicitation": {"form": {}}},
        });
        let first = json!({
            "name": "resolve-library-id",
            "arguments": {"libraryName": "tokio"},
            "_meta": meta,
        });
        let (status, _, body) = call(
            &policy,
            DEV_IP,
            "POST",
            "/v1/mcp/docs",
            Some(rpc(2, "tools/call", first.clone())),
            &[PROTOCOL_VERSION],
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let answer: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(answer["result"]["resultType"], "input_required");
        assert_eq!(answer["result"]["requestState"], "opaque-1");
        assert_eq!(
            answer["result"]["inputRequests"]["approval_choice"]["method"],
            "elicitation/create"
        );

        // The same call again, with the state and the user's answer beside its arguments.
        let mut again = first.clone();
        again["requestState"] = answer["result"]["requestState"].clone();
        again["inputResponses"] = json!({"approval_choice": {
            "action": "accept",
            "content": {"approval_choice": "ALLOW_ONCE"},
        }});
        let (status, _, body) = call(
            &policy,
            DEV_IP,
            "POST",
            "/v1/mcp/docs",
            Some(rpc(3, "tools/call", again.clone())),
            &[PROTOCOL_VERSION],
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let answer: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(answer["result"]["resultType"], "complete");
        assert_eq!(
            answer["result"]["content"][0]["text"],
            "resolved after approval"
        );

        let posts = seen.posts.lock().unwrap();
        assert_eq!(posts.len(), 2);
        assert_eq!(posts[0].message["params"], first);
        assert_eq!(posts[1].message["params"], again);
        assert!(
            posts
                .iter()
                .all(|p| p.headers["mcp-name"] == "resolve-library-id")
        );
        std::fs::remove_file(key).unwrap();
    }

    #[tokio::test]
    async fn a_server_that_takes_post_alone_has_get_and_delete_refused_with_its_allow() {
        let (_seen, port) = fake_server().await;
        let key = key_file("post-alone");
        let policy = policy(&format!("http://localhost:{port}/stateless"), &key);
        let (status, headers, body) = call(
            &policy,
            DEV_IP,
            "GET",
            "/v1/mcp/docs",
            None,
            &[PROTOCOL_VERSION, ("accept", "text/event-stream")],
        )
        .await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "{body}");
        assert_eq!(headers[header::ALLOW], "POST");
        let (status, headers, body) =
            call(&policy, DEV_IP, "DELETE", "/v1/mcp/docs", None, &[]).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "{body}");
        assert_eq!(headers[header::ALLOW], "POST");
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
    fn header_values_are_encoded_as_2026_07_28_says() {
        let encoded = |v: &str| encoded_header_value(v).to_str().unwrap().to_owned();
        // The examples of the specification.
        assert_eq!(encoded("us-west1"), "us-west1");
        assert_eq!(encoded("Hello, 世界"), "=?base64?SGVsbG8sIOS4lueVjA==?=");
        assert_eq!(encoded(" padded "), "=?base64?IHBhZGRlZCA=?=");
        assert_eq!(encoded("line1\nline2"), "=?base64?bGluZTEKbGluZTI=?=");
        // Spaces inside are plain; a tab, a DEL, and what looks encoded already are not.
        assert_eq!(encoded("a b"), "a b");
        assert_eq!(encoded("a\tb"), "=?base64?YQli?=");
        assert_eq!(encoded("a\u{7f}"), "=?base64?YX8=?=");
        assert_eq!(
            encoded("=?base64?eA==?="),
            "=?base64?PT9iYXNlNjQ/ZUE9PT89?="
        );
        assert_eq!(encoded("=?base64"), "=?base64");

        let headers = |message: Value| -> Vec<(&str, String)> {
            mirrored_headers(&message)
                .into_iter()
                .map(|(name, value)| (name, value.to_str().unwrap().to_owned()))
                .collect()
        };
        assert_eq!(
            headers(rpc(1, "tools/call", json!({"name": "検索"}))),
            [
                ("mcp-method", "tools/call".to_owned()),
                ("mcp-name", "=?base64?5qSc57Si?=".to_owned()),
            ]
        );
        // A name that is not a string is not said; the server judges the message.
        assert_eq!(
            headers(rpc(1, "tools/call", json!({"name": 7}))),
            [("mcp-method", "tools/call".to_owned())]
        );
        // A task is named by its id.
        for method in ["tasks/get", "tasks/update", "tasks/cancel"] {
            assert_eq!(
                headers(rpc(1, method, json!({"taskId": "task-7"}))),
                [
                    ("mcp-method", method.to_owned()),
                    ("mcp-name", "task-7".to_owned()),
                ]
            );
        }
        // Other methods have no name said.
        assert_eq!(
            headers(rpc(1, "completion/complete", json!({"name": "x"}))),
            [("mcp-method", "completion/complete".to_owned())]
        );
        // A response has neither, and a method that cannot be a header goes without one.
        assert!(headers(json!({"jsonrpc": "2.0", "id": 1, "result": {}})).is_empty());
        assert!(headers(rpc(1, "検索", json!({}))).is_empty());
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
