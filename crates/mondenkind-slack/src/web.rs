//! The Slack Web API: every method is `POST https://slack.com/api/<method>` with a JSON body and
//! a bearer token, answering `{"ok": true, ...}` or `{"ok": false, "error": "..."}`.

use std::fmt;

use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_TYPE, RETRY_AFTER};
use http::{HeaderValue, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use tracing::debug;

/// Where the Web API lives, unless a test says otherwise.
pub const DEFAULT_BASE_URL: &str = "https://slack.com/api/";

/// A Slack token: `xoxb-` for the bot, `xapp-` for the app. Never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct Token(String);

impl Token {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(redacted)")
    }
}

/// How long one call to Slack may take.
const CALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

#[derive(Debug, thiserror::Error)]
pub enum WebApiError {
    #[error("could not load the system's root certificates: {0}")]
    RootCertificates(#[source] std::io::Error),
    #[error("could not build the request: {0}")]
    Request(#[source] http::Error),
    #[error("could not encode the request body: {0}")]
    Encode(#[source] serde_json::Error),
    #[error("could not reach Slack: {0}")]
    Transport(#[source] hyper_util::client::legacy::Error),
    #[error("could not read the response: {0}")]
    Body(#[source] hyper::Error),
    #[error("Slack answered HTTP {0}")]
    Status(StatusCode),
    #[error("{method}: no answer from Slack within {limit:?}")]
    Timeout {
        method: String,
        limit: std::time::Duration,
    },
    /// Slack asks to wait; `retry_after` is in seconds when Slack said how long.
    #[error("rate limited by Slack (retry after {retry_after:?} seconds)")]
    RateLimited { retry_after: Option<u64> },
    #[error("could not decode the response of {method}: {source}")]
    Decode {
        method: String,
        #[source]
        source: serde_json::Error,
    },
    /// Slack refused the call; `error` is its code, as in `channel_not_found`, and `messages`
    /// is what it said besides about what is wrong, as in "must be less than 3001 characters
    /// [json-pointer:/blocks/2/text/text]": often nothing.
    #[error("{method} failed: {error}{}", explained(.messages))]
    Slack {
        method: String,
        error: String,
        messages: Vec<String>,
    },
}

/// The most of Slack's messages about a refusal that are kept, and the most characters of one.
/// They are Slack's words and go into the log, so they are kept to a size and to one line.
const MESSAGES: usize = 5;
const MESSAGE_CHARS: usize = 300;

/// What Slack said about a refusal besides its code: the strings of `response_metadata.messages`.
fn messages(response: &Value) -> Vec<String> {
    let said = response
        .pointer("/response_metadata/messages")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let mut kept: Vec<String> = said
        .iter()
        .filter_map(Value::as_str)
        .take(MESSAGES)
        .map(|message| {
            let mut line: String = message
                .chars()
                .take(MESSAGE_CHARS)
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect();
            if message.chars().nth(MESSAGE_CHARS).is_some() {
                line.push('\u{2026}');
            }
            line
        })
        .collect();
    if said.len() > kept.len() {
        kept.push(format!("and {} more", said.len() - kept.len()));
    }
    kept
}

/// Slack's messages as they follow its code in an error: nothing when there are none.
fn explained(messages: &[String]) -> String {
    if messages.is_empty() {
        String::new()
    } else {
        format!(" ({})", messages.join("; "))
    }
}

/// A client for the Web API, bound to one token. Cheap to clone; clones share connections.
#[derive(Clone, Debug)]
pub struct WebApi {
    client: Client<HttpsConnector<HttpConnector>, Full<Bytes>>,
    token: Token,
    base_url: String,
}

impl WebApi {
    pub fn new(token: Token) -> Result<Self, WebApiError> {
        let https = HttpsConnectorBuilder::new()
            .with_provider_and_native_roots(rustls::crypto::ring::default_provider())
            .map_err(WebApiError::RootCertificates)?
            .https_or_http()
            .enable_http1()
            .build();
        Ok(Self {
            client: Client::builder(TokioExecutor::new()).build(https),
            token,
            base_url: DEFAULT_BASE_URL.to_owned(),
        })
    }

    /// Sends every call to `base_url` instead of Slack; for tests. Must end with `/`.
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into();
        self
    }

    /// Calls `method` with `body` and decodes the fields next to `"ok": true` into `T`.
    pub async fn call<T: DeserializeOwned>(
        &self,
        method: &str,
        body: &impl Serialize,
    ) -> Result<T, WebApiError> {
        // A call that never ends would hold up whatever waits for it, for good.
        tokio::time::timeout(CALL_TIMEOUT, self.call_unlimited(method, body))
            .await
            .map_err(|_| WebApiError::Timeout {
                method: method.to_owned(),
                limit: CALL_TIMEOUT,
            })?
    }

    async fn call_unlimited<T: DeserializeOwned>(
        &self,
        method: &str,
        body: &impl Serialize,
    ) -> Result<T, WebApiError> {
        let body = serde_json::to_vec(body).map_err(WebApiError::Encode)?;
        let request = Request::post(format!("{}{method}", self.base_url))
            .header(AUTHORIZATION, self.bearer())
            .header(CONTENT_TYPE, "application/json; charset=utf-8")
            .body(Full::new(Bytes::from(body)))
            .map_err(WebApiError::Request)?;
        let response = self
            .client
            .request(request)
            .await
            .map_err(WebApiError::Transport)?;
        let status = response.status();
        if status == StatusCode::TOO_MANY_REQUESTS {
            let retry_after = response
                .headers()
                .get(RETRY_AFTER)
                .and_then(|v| v.to_str().ok()?.parse().ok());
            return Err(WebApiError::RateLimited { retry_after });
        }
        if !status.is_success() {
            return Err(WebApiError::Status(status));
        }
        let bytes = response
            .into_body()
            .collect()
            .await
            .map_err(WebApiError::Body)?
            .to_bytes();
        let decode = |source| WebApiError::Decode {
            method: method.to_owned(),
            source,
        };
        let value: Value = serde_json::from_slice(&bytes).map_err(decode)?;
        if value.get("ok").and_then(Value::as_bool) != Some(true) {
            let error = value
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("unknown error")
                .to_owned();
            debug!(method, error, response = %value, "Slack refused the call");
            return Err(WebApiError::Slack {
                method: method.to_owned(),
                error,
                messages: messages(&value),
            });
        }
        serde_json::from_value(value).map_err(decode)
    }

    fn bearer(&self) -> HeaderValue {
        let mut value =
            HeaderValue::from_str(&format!("Bearer {}", self.token.0)).expect("tokens are ASCII");
        value.set_sensitive(true);
        value
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};

    use http_body_util::BodyExt;
    use hyper::body::Incoming;
    use hyper::server::conn::http1;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use serde::Deserialize;
    use serde_json::json;
    use tokio::net::TcpListener;

    use super::*;

    /// One request as the fake Slack saw it.
    #[derive(Clone, Debug)]
    pub(crate) struct Seen {
        pub(crate) path: String,
        pub(crate) authorization: String,
        pub(crate) content_type: String,
        pub(crate) body: Value,
    }

    /// Serves one canned response to every request, and records what it received.
    pub(crate) async fn fake_slack(
        status: StatusCode,
        headers: Vec<(&'static str, &'static str)>,
        body: Value,
    ) -> (String, Arc<Mutex<Vec<Seen>>>) {
        fake_slack_with(move |_, _| (status, headers.clone(), body.clone())).await
    }

    /// Answers each request with whatever `respond` says for its path and body, and records
    /// what it received.
    pub(crate) async fn fake_slack_with(
        respond: impl Fn(&str, &Value) -> (StatusCode, Vec<(&'static str, &'static str)>, Value)
        + Clone
        + Send
        + Sync
        + 'static,
    ) -> (String, Arc<Mutex<Vec<Seen>>>) {
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorded = seen.clone();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let recorded = recorded.clone();
                let respond = respond.clone();
                let service = service_fn(move |request: Request<Incoming>| {
                    let recorded = recorded.clone();
                    let respond = respond.clone();
                    async move {
                        let header = |name: &str| {
                            request
                                .headers()
                                .get(name)
                                .map(|v| v.to_str().unwrap().to_owned())
                                .unwrap_or_default()
                        };
                        let path = request.uri().path().to_owned();
                        let authorization = header("authorization");
                        let content_type = header("content-type");
                        let bytes = request.into_body().collect().await.unwrap().to_bytes();
                        let body: Value = serde_json::from_slice(&bytes).unwrap();
                        let (status, headers, body_out) = respond(&path, &body);
                        recorded.lock().unwrap().push(Seen {
                            path,
                            authorization,
                            content_type,
                            body,
                        });
                        let body = body_out;
                        let mut response = http::Response::builder().status(status);
                        for (name, value) in headers {
                            response = response.header(name, value);
                        }
                        response.body(Full::new(Bytes::from(body.to_string())))
                    }
                });
                tokio::spawn(async move {
                    http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await
                        .ok();
                });
            }
        });
        (format!("http://{address}/api/"), seen)
    }

    fn api(base_url: String) -> WebApi {
        WebApi::new(Token::new("xoxb-test"))
            .unwrap()
            .with_base_url(base_url)
    }

    #[derive(Debug, Deserialize, PartialEq)]
    struct Posted {
        channel: String,
        ts: String,
    }

    #[tokio::test]
    async fn successful_calls_are_decoded_and_sent_as_json_with_a_bearer_token() {
        let (base, seen) = fake_slack(
            StatusCode::OK,
            vec![],
            json!({"ok": true, "channel": "D0123", "ts": "1700000000.000100"}),
        )
        .await;

        let posted: Posted = api(base)
            .call(
                "chat.postMessage",
                &json!({"channel": "U0ALICE", "text": "hi"}),
            )
            .await
            .unwrap();

        assert_eq!(
            posted,
            Posted {
                channel: "D0123".into(),
                ts: "1700000000.000100".into()
            }
        );
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].path, "/api/chat.postMessage");
        assert_eq!(seen[0].authorization, "Bearer xoxb-test");
        assert!(seen[0].content_type.starts_with("application/json"));
        assert_eq!(seen[0].body, json!({"channel": "U0ALICE", "text": "hi"}));
    }

    #[tokio::test]
    async fn slack_errors_carry_their_code() {
        let (base, _) = fake_slack(
            StatusCode::OK,
            vec![],
            json!({"ok": false, "error": "channel_not_found"}),
        )
        .await;

        let error = api(base)
            .call::<Value>("chat.postMessage", &json!({}))
            .await
            .unwrap_err();

        assert!(
            matches!(&error, WebApiError::Slack { method, error, messages } if method == "chat.postMessage" && error == "channel_not_found" && messages.is_empty()),
            "{error}"
        );
        assert_eq!(
            error.to_string(),
            "chat.postMessage failed: channel_not_found"
        );
    }

    #[tokio::test]
    async fn slack_errors_carry_what_slack_said_about_them() {
        let (base, _) = fake_slack(
            StatusCode::OK,
            vec![],
            json!({
                "ok": false,
                "error": "invalid_blocks",
                "response_metadata": {"messages": [
                    "[ERROR] must be less than 3001 characters [json-pointer:/blocks/2/text/text]",
                    "[ERROR] must be less than 151 characters [json-pointer:/blocks/0/text/text]",
                ]},
            }),
        )
        .await;

        let error = api(base)
            .call::<Value>("chat.postMessage", &json!({}))
            .await
            .unwrap_err();

        assert_eq!(
            error.to_string(),
            "chat.postMessage failed: invalid_blocks ([ERROR] must be less than 3001 characters \
             [json-pointer:/blocks/2/text/text]; [ERROR] must be less than 151 characters \
             [json-pointer:/blocks/0/text/text])"
        );
    }

    #[test]
    fn what_slack_said_is_kept_to_a_size_and_to_one_line() {
        let said = |messages: Value| {
            super::messages(&json!({"ok": false, "response_metadata": {"messages": messages}}))
        };

        // Nothing said, or said in a form that is not Slack's.
        assert!(super::messages(&json!({"ok": false, "error": "x"})).is_empty());
        assert!(super::messages(&json!({"response_metadata": {}})).is_empty());
        assert!(said(json!("not a list")).is_empty());
        assert_eq!(said(json!([1, "a", {"b": 2}])), ["a", "and 2 more"]);
        assert_eq!(explained(&[]), "");

        // As many as are kept, and one more.
        let five: Vec<String> = (1..=5).map(|n| format!("m{n}")).collect();
        assert_eq!(said(json!(five)), five);
        let six: Vec<String> = (1..=6).map(|n| format!("m{n}")).collect();
        assert_eq!(
            said(json!(six)),
            ["m1", "m2", "m3", "m4", "m5", "and 1 more"]
        );

        // As long as one is kept, and one character more; characters are not split.
        let whole = "\u{5374}".repeat(300);
        assert_eq!(said(json!([whole])), [whole.as_str()]);
        assert_eq!(
            said(json!([format!("{whole}x")])),
            [format!("{whole}\u{2026}")]
        );

        // One line, whatever was said.
        assert_eq!(said(json!(["a\nb\u{1b}[31mc\u{7f}"])), ["a b [31mc "]);
    }

    #[tokio::test]
    async fn rate_limits_report_the_retry_delay() {
        let (base, _) = fake_slack(
            StatusCode::TOO_MANY_REQUESTS,
            vec![("retry-after", "30")],
            json!({"ok": false, "error": "ratelimited"}),
        )
        .await;

        let error = api(base)
            .call::<Value>("chat.update", &json!({}))
            .await
            .unwrap_err();

        assert!(
            matches!(
                error,
                WebApiError::RateLimited {
                    retry_after: Some(30)
                }
            ),
            "{error}"
        );
    }

    #[tokio::test]
    async fn other_statuses_and_garbage_are_errors() {
        let (base, _) = fake_slack(StatusCode::BAD_GATEWAY, vec![], json!({})).await;
        let error = api(base)
            .call::<Value>("auth.test", &json!({}))
            .await
            .unwrap_err();
        assert!(
            matches!(error, WebApiError::Status(StatusCode::BAD_GATEWAY)),
            "{error}"
        );

        let (base, _) = fake_slack(StatusCode::OK, vec![], json!({"ok": true, "ts": 5})).await;
        let error = api(base)
            .call::<Posted>("auth.test", &json!({}))
            .await
            .unwrap_err();
        assert!(
            matches!(&error, WebApiError::Decode { method, .. } if method == "auth.test"),
            "{error}"
        );
    }

    #[test]
    fn tokens_are_not_printed() {
        assert_eq!(
            format!("{:?}", Token::new("xoxb-secret")),
            "Token(redacted)"
        );
        assert!(!format!("{:?}", api("http://localhost/".into())).contains("secret"));
    }
}
