//! The operator API from the operator's side: what `apply` and `kubernetes` send to a running
//! ProxyBox over loopback, and the token it takes, which ProxyBox makes and both sides read
//! from the same file (`[api] admin_token_file`).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use http_body_util::{BodyExt, Full};
use mondenkind_api as api;

#[derive(Debug, thiserror::Error)]
pub enum AdminError {
    #[error("admin API at {address}: {source}")]
    Transport {
        address: SocketAddr,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    #[error("the admin API refused: {0}")]
    Refused(String),
    /// ProxyBox answered that it failed (a 5xx), such as when its store did not save: it did
    /// not refuse what it was asked, and may take it when asked again.
    #[error("the admin API failed ({status}): {message}")]
    Failed {
        status: http::StatusCode,
        message: String,
    },
    #[error(
        "admin token {path}: {source} (ProxyBox makes it when it starts; `[api] admin_token_file` says where)"
    )]
    Token {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

/// Where the admin API is, and the token it takes. The token never shows in `Debug`.
#[derive(Clone)]
pub struct AdminApi {
    pub address: SocketAddr,
    token: String,
}

impl std::fmt::Debug for AdminApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminApi")
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

impl AdminApi {
    pub fn new(address: SocketAddr, token: String) -> Self {
        Self { address, token }
    }

    /// The admin API at `address`, with the token `path` holds.
    pub fn with_token_file(address: SocketAddr, path: &Path) -> Result<Self, AdminError> {
        Ok(Self::new(address, read_token(path)?))
    }
}

/// The token in `path`, without surrounding whitespace.
pub fn read_token(path: &Path) -> Result<String, AdminError> {
    let token_error = |source| AdminError::Token {
        path: path.to_owned(),
        source,
    };
    let text = std::fs::read_to_string(path).map_err(token_error)?;
    let token = text.trim();
    if token.is_empty() {
        return Err(token_error(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "empty",
        )));
    }
    Ok(token.to_owned())
}

/// The token in `path`, made there (32 random bytes, base64url, mode 0600) when there is
/// none: what the running ProxyBox asks for.
pub fn token_or_create(path: &Path) -> Result<String, AdminError> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    if path.exists() {
        return read_token(path);
    }
    let token_error = |source| AdminError::Token {
        path: path.to_owned(),
        source,
    };
    let mut bytes = [0u8; 32];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes)
        .map_err(|_| token_error(std::io::Error::other("no system randomness")))?;
    let token = {
        use base64::Engine;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    };
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(token_error)?;
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(token_error)?;
    file.write_all(format!("{token}\n").as_bytes())
        .map_err(token_error)?;
    tracing::info!(path = %path.display(), "made the admin API's token");
    Ok(token)
}

/// Who called the admin API, as the token says: the operator (the shared token), or a person
/// with a token of their own (`[api.admin_users]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdminCaller {
    Operator,
    Person(mondenkind_core::UserId),
}

/// The tokens the admin API takes: the operator's, and each person's, never the same.
#[derive(Clone)]
pub struct AdminTokens {
    operator: String,
    people: Vec<(mondenkind_core::UserId, String)>,
}

#[derive(Debug, thiserror::Error)]
pub enum AdminTokensError {
    #[error(
        "[api.admin_users] {0}: the token is the operator's (admin_token_file); a person's token must be their own, or what the operator's holders do is on the audit trail as {0}'s"
    )]
    Shared(mondenkind_core::UserId),
}

impl AdminTokens {
    /// Only the operator's token.
    pub fn operator(token: String) -> Self {
        Self {
            operator: token,
            people: Vec::new(),
        }
    }

    /// The operator's token and people's own, refusing a person's that is the operator's:
    /// what its holders do would be on the trail as that person's.
    pub fn new(
        operator: String,
        people: Vec<(mondenkind_core::UserId, String)>,
    ) -> Result<Self, AdminTokensError> {
        if let Some((user, _)) = people.iter().find(|(_, token)| *token == operator) {
            return Err(AdminTokensError::Shared(user.clone()));
        }
        Ok(Self { operator, people })
    }

    /// Whose `given` is, comparing with every token in a time that tells nothing. The
    /// operator's token is the operator's, whatever else it might also be.
    fn caller(&self, given: &str) -> Option<AdminCaller> {
        let mut person = None;
        for (user, token) in &self.people {
            if same(given.as_bytes(), token.as_bytes()) {
                person = Some(AdminCaller::Person(user.clone()));
            }
        }
        if same(given.as_bytes(), self.operator.as_bytes()) {
            return Some(AdminCaller::Operator);
        }
        person
    }
}

/// People's own tokens, read from the files `[api.admin_users]` names: each name a user's,
/// each token different from the others.
pub fn people_tokens(
    files: &std::collections::BTreeMap<String, PathBuf>,
) -> Result<Vec<(mondenkind_core::UserId, String)>, AdminError> {
    let mut people: Vec<(mondenkind_core::UserId, String)> = Vec::new();
    for (name, path) in files {
        let invalid = |problem: String| AdminError::Token {
            path: path.clone(),
            source: std::io::Error::new(std::io::ErrorKind::InvalidData, problem),
        };
        let user = mondenkind_core::UserId::new(name.as_str())
            .map_err(|e| invalid(format!("[api.admin_users] {name:?}: {e}")))?;
        let token = read_token(path)?;
        if token.len() < 32 {
            return Err(invalid(
                "shorter than 32 characters; make it with `openssl rand -base64 32`".to_owned(),
            ));
        }
        if let Some((other, _)) = people.iter().find(|(_, t)| *t == token) {
            return Err(invalid(format!("the same token as {other}'s")));
        }
        people.push((user, token));
    }
    Ok(people)
}

/// `router` answering only requests with `Authorization: Bearer <token>` of one of `tokens`,
/// which then carry the [`AdminCaller`] as an extension; the others get 401.
pub fn guarded(router: axum::Router, tokens: AdminTokens) -> axum::Router {
    use axum::response::IntoResponse;

    let tokens = std::sync::Arc::new(tokens);
    router.layer(axum::middleware::from_fn(
        move |mut request: axum::extract::Request, next: axum::middleware::Next| {
            let tokens = tokens.clone();
            async move {
                let given = request
                    .headers()
                    .get(http::header::AUTHORIZATION)
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| value.strip_prefix("Bearer "));
                if let Some(caller) = given.and_then(|given| tokens.caller(given)) {
                    request.extensions_mut().insert(caller);
                    return next.run(request).await;
                }
                (
                    http::StatusCode::UNAUTHORIZED,
                    [(http::header::WWW_AUTHENTICATE, "Bearer")],
                    axum::Json(api::Error {
                        code: api::ErrorCode::Unauthorized,
                        message: "the admin API takes `Authorization: Bearer <token>`, the token in [api] admin_token_file".to_owned(),
                    }),
                )
                    .into_response()
            }
        },
    ))
}

/// `router` answering no environment: their addresses get 403, whatever token they bring. An
/// admin API that listens beyond loopback, as behind a port Docker publishes, may be within
/// their reach, and no environment is to decide its own requests.
pub fn not_for_environments(
    router: axum::Router,
    policy: crate::state::SharedPolicy,
) -> axum::Router {
    use axum::extract::ConnectInfo;
    use axum::response::IntoResponse;

    router.layer(axum::middleware::from_fn(
        move |ConnectInfo(peer): ConnectInfo<SocketAddr>,
              request: axum::extract::Request,
              next: axum::middleware::Next| {
            let environment = crate::state::read(&policy)
                .identify(peer.ip())
                .map(|environment| environment.id.clone());
            async move {
                let Some(environment) = environment else {
                    return next.run(request).await;
                };
                tracing::warn!(%environment, %peer, "refused: an environment called the admin API");
                (
                    http::StatusCode::FORBIDDEN,
                    axum::Json(api::Error {
                        code: api::ErrorCode::Unauthorized,
                        message: "the admin API is not for environments".to_owned(),
                    }),
                )
                    .into_response()
            }
        },
    ))
}

/// Whether `a` and `b` are equal, in a time that does not tell where they differ.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

impl AdminError {
    /// Whether ProxyBox could not be reached at all, as opposed to having answered.
    pub fn is_transport(&self) -> bool {
        matches!(self, AdminError::Transport { .. })
    }

    /// Whether asking again may be answered otherwise: ProxyBox was not reached, or failed
    /// rather than refused what it was asked. Either way, what it has now is not known.
    pub fn is_temporary(&self) -> bool {
        matches!(
            self,
            AdminError::Transport { .. } | AdminError::Failed { .. }
        )
    }
}

/// The error ProxyBox's answer `status`, not a success, with `body` says.
fn answered_error(status: http::StatusCode, body: &[u8]) -> AdminError {
    let message = serde_json::from_slice::<api::Error>(body)
        .map(|e| e.message)
        .unwrap_or_else(|_| format!("HTTP {status}"));
    if status.is_server_error() {
        AdminError::Failed { status, message }
    } else {
        AdminError::Refused(message)
    }
}

/// The running ProxyBox's audit trail since `since` (`24h`), for one environment or all, as
/// the API gives it.
pub async fn get_audit(
    admin: &AdminApi,
    since: &str,
    environment: Option<&str>,
) -> Result<Vec<serde_json::Value>, AdminError> {
    let address = admin.address;
    let transport = |source: Box<dyn std::error::Error + Send + Sync>| AdminError::Transport {
        address,
        source,
    };
    let encode = |text: &str| -> String {
        text.bytes()
            .map(|b| match b {
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                    (b as char).to_string()
                }
                _ => format!("%{b:02X}"),
            })
            .collect()
    };
    let mut uri = format!("http://{address}/v1/audit?since={}", encode(since));
    if let Some(environment) = environment {
        uri.push_str(&format!("&environment={}", encode(environment)));
    }
    let client = hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
        .build_http::<Full<bytes::Bytes>>();
    let request = http::Request::get(uri)
        .header(
            http::header::AUTHORIZATION,
            format!("Bearer {}", admin.token),
        )
        .body(Full::new(bytes::Bytes::new()))
        .map_err(|e| transport(Box::new(e)))?;
    let response = client
        .request(request)
        .await
        .map_err(|e| transport(Box::new(e)))?;
    let status = response.status();
    let body = response
        .into_body()
        .collect()
        .await
        .map_err(|e| transport(Box::new(e)))?
        .to_bytes();
    if !status.is_success() {
        return Err(answered_error(status, &body));
    }
    serde_json::from_slice(&body).map_err(|e| transport(Box::new(e)))
}

/// Replaces the running ProxyBox's definitions with `text`, a definitions file's contents.
pub async fn put_definitions(
    admin: &AdminApi,
    text: String,
) -> Result<api::DefinitionsSummary, AdminError> {
    let address = admin.address;
    let transport = |source: Box<dyn std::error::Error + Send + Sync>| AdminError::Transport {
        address,
        source,
    };
    let client = hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
        .build_http::<Full<bytes::Bytes>>();
    let request = http::Request::put(format!("http://{address}/v1/definitions"))
        .header(http::header::CONTENT_TYPE, "application/toml")
        .header(
            http::header::AUTHORIZATION,
            format!("Bearer {}", admin.token),
        )
        .body(Full::new(bytes::Bytes::from(text)))
        .map_err(|e| transport(Box::new(e)))?;
    let response = client
        .request(request)
        .await
        .map_err(|e| transport(Box::new(e)))?;
    let status = response.status();
    let body = response
        .into_body()
        .collect()
        .await
        .map_err(|e| transport(Box::new(e)))?
        .to_bytes();
    if !status.is_success() {
        return Err(answered_error(status, &body));
    }
    serde_json::from_slice(&body).map_err(|e| transport(Box::new(e)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tower::ServiceExt;

    #[test]
    fn the_token_is_made_once_and_kept_to_its_owner() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("mondenkind-admin-{}", uuid::Uuid::new_v4()));
        let path = dir.join("state/admin.token");
        let made = token_or_create(&path).unwrap();
        assert!(made.len() >= 43, "{made}");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(token_or_create(&path).unwrap(), made);
        assert_eq!(read_token(&path).unwrap(), made);
        // Another ProxyBox's token is another.
        assert_ne!(
            token_or_create(&dir.join("other/admin.token")).unwrap(),
            made
        );
        let missing = read_token(&dir.join("none")).unwrap_err().to_string();
        assert!(missing.contains("ProxyBox makes it"), "{missing}");
        assert!(
            !format!(
                "{:?}",
                AdminApi::new("127.0.0.1:9090".parse().unwrap(), made.clone())
            )
            .contains(&made)
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn the_admin_api_answers_only_its_tokens_and_says_whose() {
        let alice = mondenkind_core::UserId::new("alice").unwrap();
        let router = guarded(
            axum::Router::new().route(
                "/v1/requests",
                axum::routing::get(|caller: axum::Extension<AdminCaller>| async move {
                    match caller.0 {
                        AdminCaller::Operator => "operator".to_owned(),
                        AdminCaller::Person(user) => format!("person {user}"),
                    }
                }),
            ),
            AdminTokens::new(
                "s3cret-token".to_owned(),
                vec![(alice, "alice-token-0123456789abcdef0123456789".to_owned())],
            )
            .unwrap(),
        );
        let call = |authorization: Option<&str>| {
            let router = router.clone();
            let mut request = http::Request::get("/v1/requests");
            if let Some(value) = authorization {
                request = request.header(http::header::AUTHORIZATION, value);
            }
            async move {
                let response = router
                    .oneshot(request.body(axum::body::Body::empty()).unwrap())
                    .await
                    .unwrap();
                let status = response.status();
                let body = response.into_body().collect().await.unwrap().to_bytes();
                (status, String::from_utf8_lossy(&body).into_owned())
            }
        };
        assert_eq!(
            call(Some("Bearer s3cret-token")).await,
            (http::StatusCode::OK, "operator".to_owned())
        );
        assert_eq!(
            call(Some("Bearer alice-token-0123456789abcdef0123456789")).await,
            (http::StatusCode::OK, "person alice".to_owned())
        );
        for refused in [
            None,
            Some("Bearer s3cret-toke"),
            Some("Bearer s3cret-token2"),
            Some("Basic czNjcmV0LXRva2Vu"),
            Some("s3cret-token"),
            Some("Bearer "),
        ] {
            assert_eq!(
                call(refused).await.0,
                http::StatusCode::UNAUTHORIZED,
                "{refused:?}"
            );
        }
        assert!(same(b"abc", b"abc"));
        assert!(!same(b"abc", b"abd") && !same(b"abc", b"ab"));
    }

    #[tokio::test]
    async fn the_admin_api_answers_no_environment() {
        let definitions = crate::definitions::DefinitionsFile::parse(
            "[users.local]\n[environments.dev]\nowner = \"user:local\"\naddresses = [\"10.213.0.0/28\"]\n",
        )
        .unwrap()
        .into_definitions()
        .unwrap();
        let policy =
            crate::state::shared_in_memory_with(definitions.policy().unwrap(), definitions);
        let router = not_for_environments(
            guarded(
                axum::Router::new().route("/v1/requests", axum::routing::get(|| async { "all" })),
                AdminTokens::operator("s3cret-token".to_owned()),
            ),
            policy,
        );
        for (peer, status) in [
            ("172.30.0.1:40000", http::StatusCode::OK),
            ("10.213.0.3:40000", http::StatusCode::FORBIDDEN),
        ] {
            let mut request = http::Request::get("/v1/requests")
                .header(http::header::AUTHORIZATION, "Bearer s3cret-token")
                .body(axum::body::Body::empty())
                .unwrap();
            request.extensions_mut().insert(axum::extract::ConnectInfo(
                peer.parse::<SocketAddr>().unwrap(),
            ));
            let response = router.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), status, "{peer}");
        }
    }

    #[test]
    fn a_failure_is_told_from_a_refusal() {
        let body = br#"{"code":"internal","message":"the store did not save"}"#;
        let failed = answered_error(http::StatusCode::INTERNAL_SERVER_ERROR, body);
        assert!(failed.is_temporary() && !failed.is_transport(), "{failed}");
        assert!(
            failed.to_string().contains("the store did not save"),
            "{failed}"
        );
        let unavailable = answered_error(http::StatusCode::SERVICE_UNAVAILABLE, b"");
        assert!(unavailable.is_temporary(), "{unavailable}");
        for status in [
            http::StatusCode::BAD_REQUEST,
            http::StatusCode::UNAUTHORIZED,
            http::StatusCode::UNPROCESSABLE_ENTITY,
        ] {
            let refused = answered_error(status, b"not json");
            assert!(
                matches!(&refused, AdminError::Refused(message) if message.contains(status.as_str())),
                "{refused}"
            );
            assert!(!refused.is_temporary(), "{refused}");
        }
    }

    #[test]
    fn a_persons_token_may_not_be_the_operators() {
        let alice = mondenkind_core::UserId::new("alice").unwrap();
        let operator = "0123456789abcdef0123456789abcdef".to_owned();
        let error = AdminTokens::new(operator.clone(), vec![(alice.clone(), operator.clone())])
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("the operator's"), "{error}");
        // Were it let through, the operator's token would still be the operator's.
        let tokens = AdminTokens {
            operator: operator.clone(),
            people: vec![(alice, operator.clone())],
        };
        assert_eq!(tokens.caller(&operator), Some(AdminCaller::Operator));
    }

    #[test]
    fn peoples_tokens_are_named_long_and_their_own() {
        let dir = std::env::temp_dir().join(format!("mondenkind-admin-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = |name: &str, token: &str| {
            let path = dir.join(name);
            std::fs::write(&path, format!("{token}\n")).unwrap();
            path
        };
        let long = "0123456789abcdef0123456789abcdef";
        let ok = std::collections::BTreeMap::from([
            ("alice".to_owned(), file("a", long)),
            ("bob".to_owned(), file("b", &format!("{long}b"))),
        ]);
        let people = people_tokens(&ok).unwrap();
        assert_eq!(people.len(), 2);
        assert_eq!(people[0].0.as_str(), "alice");
        for (files, problem) in [
            (vec![("Alice", file("c", long))], "Alice"),
            (vec![("carol", file("d", "short"))], "shorter than 32"),
            (
                vec![("carol", file("e", long)), ("dave", file("f", long))],
                "same token as carol",
            ),
            (vec![("erin", dir.join("missing"))], "ProxyBox makes it"),
        ] {
            let files = files
                .into_iter()
                .map(|(name, path)| (name.to_owned(), path))
                .collect();
            let error = people_tokens(&files).unwrap_err().to_string();
            assert!(error.contains(problem), "{problem}: {error}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
